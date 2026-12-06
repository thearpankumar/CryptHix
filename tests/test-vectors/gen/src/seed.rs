//! Vector inputs as fuzz seeds.

use crate::test_case::{Input, TestCase};
use crate::vector_set::sets;

/// Which fuzz targets a seed feeds.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum SeedTarget {
    /// A whole file starting with a preamble.
    Preamble,
    /// A CBOR document.
    Cbor,
    /// A store name.
    StoreKey,
    /// A TOML config file.
    Config,
    /// The text of the guard's `guard.toml` (A8).
    GuardToml,
    /// The text form of an ID or counter.
    IdText,
    /// The arguments of the `crypthix` program, split at NUL bytes.
    CliArgs,
    /// A request of the daemon's socket API.
    ApiMessage,
    /// A script of requests of the kernel's file-system protocol (an operation byte, a caller byte,
    /// two selectors, then the fields of the operation).
    FuseRequest,
    /// A mode byte, then a request of the root helper or a mount table.
    HelperRequest,
    /// The details of an approval, a policy change or a deny summary of the genome log (CBOR).
    AdminDetails,
    /// A CX-AEAD sealed field.
    Sealed,
    /// An Ed25519 public key, signature and message.
    Signed,
    /// A data blob's inner plaintext.
    Inner,
    /// A zstd frame after its `plain_len` as a 24-bit big-endian number.
    Frame,
    /// A chunk's plaintext.
    Chunk,
    /// The input of the `chunker` target: a 24-bit big-endian length, four read sizes, the
    /// chunker seed, the vault ID, the data key (all zero for zeros or a pattern) and the
    /// pattern, which the target repeats over the file.
    Chunker,
    /// The `pack_header` target's input: the size class minus 18, the pack kind minus 1, then the
    /// CBOR of the header, which the target pads, seals under its own key and reads back.
    PackHeader,
    /// The `shard_open` target's input: a 96-byte shard header plaintext.
    Shard,
    /// The `manifest_open` target's input: a manifest body, which the target signs and seals.
    Manifest,
    /// The `index_path` target's input: a path.
    Path,
    /// The `index_entry` target's input: the CBOR of a leaf entry, or of the index root of the
    /// signed vault root, which the target reads as both.
    IndexEntry,
    /// The `index_read` target's input: a mode byte, a two-byte pick and edits of four bytes
    /// (blob, two bytes of position, value to xor).
    IndexRead,
    /// The `table_structure` target's input: a selector byte, then the CBOR of the structure.
    TableStructure,
    /// The `tree_node` target's input: a kind byte, a level byte, then the CBOR of the node.
    TreeNode,
    /// The `tree_read` target's input: a mode byte, a two-byte key number and edits of four
    /// bytes (blob, two bytes of position, value to xor).
    TreeRead,
    /// The `table_load` target's input: a mode byte and edits of four bytes (selector, two bytes
    /// of position, value to xor).
    TableLoad,
    /// The `root_open` target's input: a mode byte, a byte for what the device remembers, then a
    /// whole root file, a clear body or the plaintext of the sealed part.
    RootOpen,
    /// The `vault_read` target's input: edits of four bytes (a pick of a stored shard whose top
    /// two bits choose flip, cut, empty or delete, two bytes of position, a value to xor).
    VaultRead,
    /// The `candidate_read` target's input: the edits of `vault_read`, of a vault whose root
    /// names a candidate tree.
    CandidateRead,
    /// The `key_file_open` target's input: a mode byte, a 32-byte key, the 16-byte vault ID and
    /// a key file.
    KeyFile,
    /// The `slot_parse` target's input: a share slot file.
    SlotParse,
    /// The `device_state` target's input: a mode byte, then a whole state file (mode 0) or the
    /// CBOR map of a state, which the target signs itself (mode 1).
    DeviceState,
    /// The `job_open` target's input: a mode byte, then a whole job file (mode 0) or the canonical
    /// map of a job's keys -1 to -7, which the target gives a MAC (mode 1).
    QueueJob,
    /// The `recovery_decode` target's input: the 16-byte vault ID and the recovery text.
    RecoveryText,
    /// The `log_segment` target's input: a mode byte, then a whole segment file (mode 0), the signed
    /// body of an entry (mode 1) or the plaintext of its sealed body (mode 2), which the target signs
    /// and seals itself.
    LogSegment,
    /// The `snapshot_open` target's input: a mode byte, then a whole record file (mode 0), the
    /// signed body of a record (mode 1), which the target signs itself, or the CBOR of one entry
    /// of the snapshot tree (mode 2).
    SnapshotOpen,
    /// The snapshot lock state of a root (TV-24).
    SnapshotLock,
    /// The `trust_open` target's input: a mode byte, then a vault ID and a config, or a master
    /// key, a vault ID and a certificate or a device set.
    TrustFile,
    /// A stream of length-prefixed frames of the link between the key holder and the notifier
    /// (M4, M-164): four bytes of big-endian length, then the body.
    NotifierLink,
    /// The payload of a stored notice, a CBOR map with the keys 1 to 5 (M4, R-149).
    NoticeDecode,
    /// A selector byte (0 URL, 1 status line, 2 signature headers, 3 list of destinations, 4 a
    /// message to the notifier, 5 a message from it), then the text that reader takes (M4, T-212).
    WebhookText,
    /// The inspector's request: a file code and a process ID, five bytes (R-160).
    InspectorRequest,
}

impl SeedTarget {
    /// The fuzz targets this kind of seed feeds, by name.
    #[must_use]
    pub const fn fuzz_targets(self) -> &'static [&'static str] {
        match self {
            SeedTarget::Preamble => &["preamble"],
            SeedTarget::Cbor => &["cbor_document", "cbor_differential"],
            SeedTarget::StoreKey => &["store_key"],
            SeedTarget::IdText => &["id_text"],
            SeedTarget::CliArgs => &["cli_args"],
            SeedTarget::ApiMessage => &["api_message"],
            SeedTarget::FuseRequest => &["fuse_request"],
            SeedTarget::HelperRequest => &["helper_request"],
            SeedTarget::AdminDetails => &["admin_details"],
            SeedTarget::Config => &["config_toml"],
            SeedTarget::GuardToml => &["guard_toml"],
            SeedTarget::Sealed => &["cx_open", "data_blob_open"],
            SeedTarget::Signed => &["verifying_key"],
            SeedTarget::Inner => &["inner_plaintext", "data_blob_open"],
            SeedTarget::Frame => &["decompress"],
            SeedTarget::Chunk => &["data_blob_open"],
            SeedTarget::Chunker => &["chunker"],
            SeedTarget::PackHeader => &["pack_header"],
            SeedTarget::Shard => &["shard_open"],
            SeedTarget::TableStructure => &["table_structure"],
            SeedTarget::TreeNode => &["tree_node"],
            SeedTarget::TreeRead => &["tree_read"],
            SeedTarget::TableLoad => &["table_load"],
            SeedTarget::Manifest => &["manifest_open"],
            SeedTarget::Path => &["index_path"],
            SeedTarget::IndexEntry => &["index_entry"],
            SeedTarget::IndexRead => &["index_read"],
            SeedTarget::RootOpen => &["root_open"],
            SeedTarget::VaultRead => &["vault_read"],
            SeedTarget::CandidateRead => &["candidate_read"],
            SeedTarget::KeyFile => &["key_file_open"],
            SeedTarget::SlotParse => &["slot_parse"],
            SeedTarget::DeviceState => &["device_state"],
            SeedTarget::QueueJob => &["job_open"],
            SeedTarget::RecoveryText => &["recovery_decode"],
            SeedTarget::TrustFile => &["trust_open"],
            SeedTarget::NotifierLink => &["notifier_link"],
            SeedTarget::NoticeDecode => &["notice_decode"],
            SeedTarget::WebhookText => &["webhook_text"],
            SeedTarget::InspectorRequest => &["inspector_request"],
            SeedTarget::LogSegment => &["log_segment"],
            SeedTarget::SnapshotOpen => &["snapshot_open"],
            SeedTarget::SnapshotLock => &["snapshot_lock"],
        }
    }
}

/// One seed input.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Seed {
    /// The kind of input.
    pub target: SeedTarget,
    /// A file name: the set and test ID, such as `tv-03-0042`.
    pub name: String,
    /// The input.
    pub bytes: Vec<u8>,
}

/// Configs that reach past the TOML parser into the schema and `validate` checks.
const CONFIGS: [(&str, &str); 5] = [
    ("empty", ""),
    (
        "local",
        "[local]\nstore_root = \"/var/lib/crypthix/00112233445566778899aabbccddeeff/store\"\n",
    ),
    ("relative-root", "[local]\nstore_root = \"store\"\n"),
    ("unknown-key", "[local]\nstore_root = \"/x\"\ncolour = 1\n"),
    ("wrong-type", "local = 3\n"),
];

/// The texts of `guard.toml` (A8): the file the daemon reads, every key, each bound at its value
/// and one over, and the mistakes the parser must refuse (the file's own size limit is built in
/// `guard_toml_seeds`).
const GUARD_TOMLS: [(&str, &str); 14] = [
    ("empty", ""),
    ("header-only", "[playbook]\n"),
    (
        "every-key",
        "[playbook]\nthrottle_score = 100\nfreeze_score = 200\nemergency_score = 300\nthrottle_per_second = 5\nvault_after_trees = 2\nfreeze_budget = 4\ncorroboration_secs = 300\nbudget_secs = 1800\nquiet_secs = 60\nrotation_gap_secs = 7200\nthrottle_secs = 120\n",
    ),
    (
        "comments",
        "# a note\n[playbook] # the table\nfreeze_score = 260 # more\n",
    ),
    (
        "rate-at-the-limit",
        "[playbook]\nthrottle_per_second = 10000\n",
    ),
    (
        "rate-over-the-limit",
        "[playbook]\nthrottle_per_second = 10001\n",
    ),
    ("rate-zero", "[playbook]\nthrottle_per_second = 0\n"),
    ("ladder-out-of-order", "[playbook]\nthrottle_score = 300\n"),
    ("ladder-equal", "[playbook]\nfreeze_score = 150\n"),
    (
        "score-too-large",
        "[playbook]\nemergency_score = 4294967296\n",
    ),
    ("unknown-key", "[playbook]\nunknown = 1\n"),
    ("key-outside-the-table", "freeze_score = 250\n"),
    ("second-table", "[playbook]\n[playbook]\n"),
    ("other-table", "[other]\nfreeze_score = 250\n"),
];

/// ID and counter texts at the edges of FS-92: zero, leading zeros, the largest counters,
/// full-length hex, wrong case and wrong length.
/// Command lines, written with a NUL between the arguments: every command, each flag, the end of
/// the options, and the mistakes the parser must refuse.
const CLI_ARGS: [(&str, &str); 53] = [
    ("init", "init\x00--generate-passphrase"),
    ("put", "--store\x00/s\x00put\x00--secret\x00a\x00b/c"),
    ("put-dashes", "put\x00--\x00src\x00--odd"),
    ("get", "get\x00--force\x00p\x00out"),
    (
        "verify",
        "--vault\x00000102030405060708090a0b0c0d0e0f\x00verify",
    ),
    ("rotate", "--retrust\x00--recovery\x00rotate\x00--root"),
    ("status", "status"),
    ("help", "--help"),
    ("empty", ""),
    ("unknown-option", "status\x00--x"),
    ("missing-value", "--store"),
    ("wrong-count", "put\x00a"),
    ("unlock", "--socket\x00/run/s\x00--recovery\x00unlock"),
    ("lock", "lock"),
    ("guard-status", "guard\x00status"),
    ("guard-canaries", "guard\x00canaries"),
    ("guard-paths", "guard\x00paths"),
    ("guard-learning", "guard\x00learning"),
    (
        "guard-except",
        "guard\x00except\x00abababababababababababababababababababababababababababababababab",
    ),
    ("guard-except-short", "guard\x00except\x00abab"),
    ("direct", "--direct\x00status"),
    ("snapshot-list", "snapshot\x00list"),
    ("snapshot-create", "--direct\x00snapshot\x00create"),
    ("restore-at", "restore\x00a/b\x00--at\x0012"),
    (
        "restore-all-at-time",
        "restore\x00--all\x00--at=2026-12-07T00:00:00Z",
    ),
    ("restore-no-at", "restore\x00a/b"),
    ("restore-bad-at", "restore\x00a\x00--at\x002026-02-30"),
    ("rollback-newest", "rollback\x00--dry-run\x00--whole"),
    (
        "rollback-program",
        "rollback\x00--polkit\x00abababababababababababababababababababababababababababababababab",
    ),
    (
        "rollback-dry-run-polkit",
        "rollback\x00--dry-run\x00--polkit",
    ),
    ("incident-list", "incident\x00list"),
    ("incident-show", "incident\x00show\x0040"),
    (
        "incident-close-polkit",
        "incident\x00close\x00--polkit\x0040",
    ),
    (
        "incident-rotate-polkit",
        "incident\x00rotate\x00--polkit\x0040",
    ),
    ("incident-revoke", "incident\x00revoke\x0040"),
    (
        "incident-unfreeze-whole-vault",
        "incident\x00unfreeze\x00--whole-vault\x0040",
    ),
    (
        "incident-rollback-whole-dry-run",
        "incident\x00rollback\x00--whole\x00--dry-run\x0040",
    ),
    ("incident-show-zero", "incident\x00show\x000"),
    ("notify-list", "notify\x00list"),
    (
        "notify-add-url",
        "notify\x00add\x00--polkit\x00slack\x00https://hooks.example.org/in",
    ),
    ("notify-add-stdin", "notify\x00add\x00siem\x00-"),
    (
        "notify-remove",
        "notify\x00remove\x000123456789abcdef0123456789abcdef",
    ),
    (
        "notify-remove-upper-case",
        "notify\x00remove\x000123456789ABCDEF0123456789ABCDEF",
    ),
    (
        "notify-test-one",
        "notify\x00test\x000123456789abcdef0123456789abcdef",
    ),
    (
        "notify-key",
        "notify\x00key\x00--polkit\x000123456789abcdef0123456789abcdef",
    ),
    ("notify-key-short-id", "notify\x00key\x000123"),
    ("tpm-status", "tpm\x00status"),
    (
        "tpm-enrol-pin-pcrs",
        "tpm\x00enrol\x00--pin\x00--polkit\x004,7",
    ),
    ("tpm-enrol-single-factor", "tpm\x00enrol\x00--single-factor"),
    ("tpm-enrol-bad-pcrs", "tpm\x00enrol\x004,,7"),
    ("tpm-remove-polkit", "tpm\x00remove\x00--polkit"),
    (
        "tpm-reseal-two-states",
        "tpm\x00reseal\x00--pin\x00abababababababababababababababababababababababababababababababab,abababababababababababababababababababababababababababababababab\x00abababababababababababababababababababababababababababababababab,abababababababababababababababababababababababababababababababab",
    ),
    ("tpm-reseal-no-state", "tpm\x00reseal"),
];

/// API requests: every method, flags, and the mistakes the parser must refuse.
const API_MESSAGES: [(&str, &str); 122] = [
    ("status", r#"{"id":1,"method":"status"}"#),
    ("lock", r#"{"id":2,"method":"lock"}"#),
    ("verify", r#"{"id":3,"method":"verify"}"#),
    ("rotate", r#"{"id":4,"method":"rotate"}"#),
    ("unlock", r#"{"id":5,"method":"unlock","recovery":true}"#),
    (
        "put",
        r#"{"id":6,"method":"put","path":"a/b.txt","secret":true}"#,
    ),
    ("get", r#"{"id":7,"method":"get","path":"a/b\u00e9.txt"}"#),
    ("unknown-method", r#"{"id":8,"method":"mounts"}"#),
    (
        "mount",
        r#"{"id":20,"method":"mount","path":"/home/u/vault"}"#,
    ),
    (
        "unmount",
        r#"{"id":21,"method":"unmount","path":"/home/u/vault"}"#,
    ),
    ("mount-status", r#"{"id":22,"method":"mount_status"}"#),
    ("mount-without-path", r#"{"id":23,"method":"mount"}"#),
    ("log", r#"{"id":24,"method":"log"}"#),
    ("prompts", r#"{"id":25,"method":"prompts"}"#),
    (
        "approve-once",
        r#"{"id":26,"method":"approve","prompt":3,"answer":"once"}"#,
    ),
    (
        "approve-always-polkit",
        r#"{"id":27,"method":"approve","prompt":3,"answer":"always","polkit":true}"#,
    ),
    (
        "approve-unknown-answer",
        r#"{"id":28,"method":"approve","prompt":3,"answer":"sometimes"}"#,
    ),
    (
        "approve-without-prompt",
        r#"{"id":29,"method":"approve","answer":"deny"}"#,
    ),
    (
        "approve-names-its-origin",
        r#"{"id":30,"method":"approve","prompt":3,"answer":"once","from":"extension"}"#,
    ),
    (
        "agent-feed",
        r#"{"id":31,"method":"agent_feed","agent":"claude-code"}"#,
    ),
    (
        "agent-feed-without-agent",
        r#"{"id":32,"method":"agent_feed"}"#,
    ),
    (
        "agent-feed-wrong-type",
        r#"{"id":33,"method":"agent_feed","agent":3}"#,
    ),
    ("review", r#"{"id":34,"method":"review"}"#),
    (
        "review-polkit",
        r#"{"id":35,"method":"review","polkit":true}"#,
    ),
    (
        "review-wrong-type",
        r#"{"id":36,"method":"review","polkit":1}"#,
    ),
    (
        "review-wrong-key",
        r#"{"id":37,"method":"review","agent":"x"}"#,
    ),
    (
        "agent-add",
        r#"{"id":38,"method":"agent_add","section":"[[agent]]\nname = \"mine\"\n"}"#,
    ),
    (
        "agent-add-polkit",
        r#"{"id":39,"method":"agent_add","section":"x","polkit":true}"#,
    ),
    (
        "agent-add-without-section",
        r#"{"id":40,"method":"agent_add"}"#,
    ),
    (
        "agent-add-wrong-type",
        r#"{"id":41,"method":"agent_add","section":3}"#,
    ),
    (
        "agent-add-names-approver",
        r#"{"id":42,"method":"agent_add","section":"x","uid":0}"#,
    ),
    ("rules", r#"{"id":43,"method":"rules"}"#),
    ("guard-status", r#"{"id":49,"method":"guard_status"}"#),
    ("guard-learning", r#"{"id":49,"method":"guard_learning"}"#),
    (
        "guard-except",
        r#"{"id":49,"method":"guard_except","program":"abababababababababababababababababababababababababababababababab"}"#,
    ),
    (
        "guard-except-polkit",
        r#"{"id":49,"method":"guard_except","program":"abababababababababababababababababababababababababababababababab","polkit":true}"#,
    ),
    (
        "guard-except-short",
        r#"{"id":49,"method":"guard_except","program":"abab"}"#,
    ),
    (
        "guard-unfreeze-vault",
        r#"{"id":49,"method":"guard_unfreeze","scope":"vault"}"#,
    ),
    (
        "guard-unfreeze-tree-polkit",
        r#"{"id":49,"method":"guard_unfreeze","scope":"abababababababababababababababababababababababababababababababab","polkit":true}"#,
    ),
    (
        "guard-unfreeze-bad-scope",
        r#"{"id":49,"method":"guard_unfreeze","scope":"all"}"#,
    ),
    (
        "guard-config",
        r#"{"id":49,"method":"guard_config","text":"[playbook]\nfreeze_score = 250\n"}"#,
    ),
    (
        "guard-config-extra-key",
        r#"{"id":49,"method":"guard_config","text":"x","uid":0}"#,
    ),
    ("tpm-status", r#"{"id":51,"method":"tpm_status"}"#),
    (
        "tpm-enrol-default",
        r#"{"id":51,"method":"tpm_enrol","consent":true}"#,
    ),
    (
        "tpm-enrol-pin-polkit",
        r#"{"id":51,"method":"tpm_enrol","pcrs":"0,4,7,23","pin":true,"polkit":true}"#,
    ),
    (
        "tpm-enrol-pcr-24",
        r#"{"id":51,"method":"tpm_enrol","pcrs":"24"}"#,
    ),
    (
        "tpm-enrol-pcrs-nine",
        r#"{"id":51,"method":"tpm_enrol","pcrs":"0,1,2,3,4,5,6,7,8"}"#,
    ),
    (
        "tpm-enrol-leading-zero",
        r#"{"id":51,"method":"tpm_enrol","pcrs":"04"}"#,
    ),
    (
        "tpm-enrol-recovery-key",
        r#"{"id":51,"method":"tpm_enrol","recovery":"a b c"}"#,
    ),
    ("tpm-remove", r#"{"id":51,"method":"tpm_remove"}"#),
    (
        "tpm-reseal-two-states",
        r#"{"id":51,"method":"tpm_reseal","states":"abababababababababababababababababababababababababababababababab,abababababababababababababababababababababababababababababababab;abababababababababababababababababababababababababababababababab,abababababababababababababababababababababababababababababababab","pin":true}"#,
    ),
    (
        "tpm-reseal-five-states",
        r#"{"id":51,"method":"tpm_reseal","states":"abababababababababababababababababababababababababababababababab;abababababababababababababababababababababababababababababababab;abababababababababababababababababababababababababababababababab;abababababababababababababababababababababababababababababababab;abababababababababababababababababababababababababababababababab"}"#,
    ),
    (
        "tpm-reseal-short-hash",
        r#"{"id":51,"method":"tpm_reseal","states":"abab"}"#,
    ),
    ("notify-list", r#"{"id":52,"method":"notify_list"}"#),
    (
        "notify-add",
        r#"{"id":52,"method":"notify_add","format":"slack","url":"https://hooks.example.org/in"}"#,
    ),
    (
        "notify-add-polkit",
        r#"{"id":52,"method":"notify_add","format":"siem","url":"https://siem.example.org:6514/in","polkit":true}"#,
    ),
    (
        "notify-add-no-url",
        r#"{"id":52,"method":"notify_add","format":"slack"}"#,
    ),
    (
        "notify-remove",
        r#"{"id":52,"method":"notify_remove","destination":"0123456789abcdef0123456789abcdef"}"#,
    ),
    (
        "notify-remove-upper-case",
        r#"{"id":52,"method":"notify_remove","destination":"0123456789ABCDEF0123456789ABCDEF"}"#,
    ),
    (
        "notify-remove-zeros",
        r#"{"id":52,"method":"notify_remove","destination":"00000000000000000000000000000000"}"#,
    ),
    (
        "notify-key",
        r#"{"id":52,"method":"notify_key","destination":"0123456789abcdef0123456789abcdef"}"#,
    ),
    (
        "notify-key-polkit",
        r#"{"id":52,"method":"notify_key","destination":"0123456789abcdef0123456789abcdef","polkit":true}"#,
    ),
    (
        "notify-key-zeros",
        r#"{"id":52,"method":"notify_key","destination":"00000000000000000000000000000000"}"#,
    ),
    (
        "notify-key-no-destination",
        r#"{"id":52,"method":"notify_key"}"#,
    ),
    ("notify-test-all", r#"{"id":52,"method":"notify_test"}"#),
    (
        "notify-test-one",
        r#"{"id":52,"method":"notify_test","destination":"0123456789abcdef0123456789abcdef"}"#,
    ),
    (
        "notify-test-extra-key",
        r#"{"id":52,"method":"notify_test","polkit":true}"#,
    ),
    ("unlock-tpm", r#"{"id":51,"method":"unlock_tpm"}"#),
    (
        "unlock-tpm-pin",
        r#"{"id":51,"method":"unlock_tpm","pin":true}"#,
    ),
    (
        "unlock-tpm-extra-key",
        r#"{"id":51,"method":"unlock_tpm","recovery":true}"#,
    ),
    (
        "guard-status-extra-key",
        r#"{"id":50,"method":"guard_status","uid":0}"#,
    ),
    (
        "snapshot-delete",
        r#"{"id":51,"method":"snapshot_delete","seq":4}"#,
    ),
    (
        "snapshot-delete-polkit",
        r#"{"id":52,"method":"snapshot_delete","seq":4,"polkit":true}"#,
    ),
    (
        "snapshot-delete-zero",
        r#"{"id":53,"method":"snapshot_delete","seq":0}"#,
    ),
    (
        "snapshot-unpin",
        r#"{"id":54,"method":"snapshot_unpin","seq":4,"polkit":false}"#,
    ),
    (
        "snapshot-pending",
        r#"{"id":55,"method":"snapshot_pending"}"#,
    ),
    (
        "snapshot-cancel",
        r#"{"id":56,"method":"snapshot_cancel","pending":3}"#,
    ),
    (
        "snapshot-cancel-zero",
        r#"{"id":57,"method":"snapshot_cancel","pending":0}"#,
    ),
    (
        "retention-set",
        r#"{"id":58,"method":"retention_set","hourly":24,"weekly":4}"#,
    ),
    (
        "retention-set-presence",
        r#"{"id":59,"method":"retention_set","daily":7,"presence":"polkit"}"#,
    ),
    (
        "retention-set-none",
        r#"{"id":60,"method":"retention_set"}"#,
    ),
    (
        "retention-set-bad-presence",
        r#"{"id":61,"method":"retention_set","daily":7,"presence":"touch"}"#,
    ),
    ("rules-extra-key", r#"{"id":44,"method":"rules","rule":1}"#),
    (
        "revoke",
        r#"{"id":45,"method":"revoke","rule":3,"policy":"abababababababababababababababababababababababababababababababab"}"#,
    ),
    (
        "revoke-short-hash",
        r#"{"id":46,"method":"revoke","rule":3,"policy":"abab"}"#,
    ),
    (
        "revoke-negative-rule",
        r#"{"id":47,"method":"revoke","rule":-1,"policy":"abababababababababababababababababababababababababababababababab"}"#,
    ),
    (
        "revoke-names-approver",
        r#"{"id":48,"method":"revoke","rule":3,"policy":"abababababababababababababababababababababababababababababababab","uid":0}"#,
    ),
    ("snapshot-list", r#"{"id":31,"method":"snapshot_list"}"#),
    ("snapshot-create", r#"{"id":32,"method":"snapshot_create"}"#),
    (
        "snapshot-restore-seq",
        r#"{"id":33,"method":"snapshot_restore","path":"docs/a","seq":7}"#,
    ),
    (
        "snapshot-restore-time",
        r#"{"id":34,"method":"snapshot_restore","path":"docs/a","time":1700000000}"#,
    ),
    (
        "snapshot-restore-both",
        r#"{"id":35,"method":"snapshot_restore","path":"a","seq":1,"time":2}"#,
    ),
    (
        "snapshot-restore-empty-path",
        r#"{"id":36,"method":"snapshot_restore","path":"","seq":1}"#,
    ),
    (
        "snapshot-restore-all-seq",
        r#"{"id":37,"method":"snapshot_restore_all","seq":7}"#,
    ),
    (
        "snapshot-restore-all-polkit",
        r#"{"id":38,"method":"snapshot_restore_all","time":1700000000,"polkit":true}"#,
    ),
    (
        "rollback-newest-dry-run",
        r#"{"id":40,"method":"rollback","dry_run":true}"#,
    ),
    (
        "rollback-program-whole-polkit",
        r#"{"id":41,"method":"rollback","program":"abababababababababababababababababababababababababababababababab","whole":true,"polkit":true}"#,
    ),
    (
        "rollback-dry-run-with-polkit",
        r#"{"id":42,"method":"rollback","dry_run":true,"polkit":true}"#,
    ),
    (
        "rollback-short-program",
        r#"{"id":43,"method":"rollback","program":"abab"}"#,
    ),
    ("incident-list", r#"{"id":44,"method":"incident_list"}"#),
    (
        "incident-show",
        r#"{"id":45,"method":"incident_show","incident":40}"#,
    ),
    (
        "incident-close-polkit",
        r#"{"id":46,"method":"incident_close","incident":41,"polkit":true}"#,
    ),
    (
        "incident-rotate",
        r#"{"id":49,"method":"incident_rotate","incident":41}"#,
    ),
    (
        "incident-revoke-polkit",
        r#"{"id":50,"method":"incident_revoke","incident":41,"polkit":true}"#,
    ),
    (
        "incident-revoke-program",
        r#"{"id":51,"method":"incident_revoke","incident":41,"program":"00"}"#,
    ),
    (
        "incident-show-zero",
        r#"{"id":47,"method":"incident_show","incident":0}"#,
    ),
    (
        "incident-close-text-number",
        r#"{"id":48,"method":"incident_close","incident":"4"}"#,
    ),
    (
        "snapshot-restore-all-bad",
        r#"{"id":39,"method":"snapshot_restore_all","seq":0}"#,
    ),
    (
        "agent-scope",
        r#"{"id":49,"method":"agent_scope","cgroup":"/a/crypthix-agent-codex-1.scope","scope_id":5}"#,
    ),
    (
        "agent-scope-id-at-max",
        r#"{"id":50,"method":"agent_scope","cgroup":"/a/crypthix-agent-codex-1.scope","scope_id":9223372036854775807}"#,
    ),
    (
        "agent-scope-id-over-max",
        r#"{"id":51,"method":"agent_scope","cgroup":"/a/crypthix-agent-codex-1.scope","scope_id":9223372036854775808}"#,
    ),
    (
        "agent-scope-negative-id",
        r#"{"id":52,"method":"agent_scope","cgroup":"/a/crypthix-agent-codex-1.scope","scope_id":-1}"#,
    ),
    (
        "agent-scope-no-id",
        r#"{"id":53,"method":"agent_scope","cgroup":"/a/crypthix-agent-codex-1.scope"}"#,
    ),
    (
        "agent-scope-names-approver",
        r#"{"id":54,"method":"agent_scope","cgroup":"/a/crypthix-agent-codex-1.scope","scope_id":5,"uid":0}"#,
    ),
    ("extra-key", r#"{"id":9,"method":"status","x":1}"#),
    ("duplicate-key", r#"{"id":1,"id":2,"method":"status"}"#),
    ("float-id", r#"{"id":1.5,"method":"status"}"#),
    (
        "deep",
        r#"{"id":1,"method":"status","a":{"b":{"c":{"d":{}}}}}"#,
    ),
    (
        "surrogate",
        r#"{"id":1,"method":"get","path":"\ud83d\ude00"}"#,
    ),
    (
        "bad-surrogate",
        r#"{"id":1,"method":"get","path":"\ud83d"}"#,
    ),
    ("array", "[1,2]"),
    ("truncated", r#"{"id":1,"meth"#),
];

const ID_TEXTS: [(&str, &str); 9] = [
    ("zero", "0"),
    ("one", "1"),
    ("leading-zero", "01"),
    ("u32-max", "4294967295"),
    ("u64-max", "18446744073709551615"),
    ("hex-16", "00112233445566778899aabbccddeeff"),
    (
        "hex-32",
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    ),
    ("hex-upper", "00112233445566778899AABBCCDDEEFF"),
    ("hex-zero", "00000000000000000000000000000000"),
];

/// `public key ‖ signature ‖ message` of RFC 8032 section 7.1 TEST 2, and the same with the
/// identity point and an order-2 point as the key.
const SIGNED: [(&str, &str); 3] = [
    (
        "rfc8032-test2",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c\
         92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00\
         72",
    ),
    (
        "identity-key",
        "0100000000000000000000000000000000000000000000000000000000000000\
         92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00\
         72",
    ),
    (
        "order-two-key",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ),
];

/// The read sizes of the chunker seeds: a 1-byte read, an interrupted read, then reads of
/// about 1 MiB and 64 KiB (see the `chunker` fuzz target).
const CHUNKER_READS: [u8; 4] = [0, 1, 0xff, 0x0f];

/// The integer input `key` of `test`.
fn int_input(test: &TestCase, key: &str) -> Option<i64> {
    test.inputs.iter().find_map(|(name, input)| match input {
        Input::Int(value) if *name == key => Some(*value),
        _ => None,
    })
}

/// The byte input `key` of `test`.
fn bytes_input<'a>(test: &'a TestCase, key: &str) -> Option<&'a [u8]> {
    test.inputs.iter().find_map(|(name, input)| match input {
        Input::Bytes(bytes) if *name == key => Some(bytes.as_slice()),
        _ => None,
    })
}

/// A 24-bit big-endian length, then `bytes`.
///
/// # Panics
///
/// If `len` is negative or does not fit in 24 bits: the vectors never hold such a length.
fn framed(len: i64, bytes: &[u8]) -> Vec<u8> {
    let len = u32::try_from(len)
        .ok()
        .filter(|len| *len < 1 << 24)
        .expect("a vector length fits in 24 bits");
    [&len.to_be_bytes()[1..], bytes].concat()
}

/// The `chunker` target's input for a TV-07 chunking test: its length, the read sizes, the
/// chunker seed, the vault ID and the data key, all zero for a run of zeros or a pattern, then
/// the pattern, which the target repeats over the zeros.
fn chunker_seed(test: &TestCase) -> Option<Vec<u8>> {
    let length = int_input(test, "length").or_else(|| int_input(test, "zeros"))?;
    let data_key = bytes_input(test, "dataKey").unwrap_or(&[0; 32]);
    let mut out = framed(length, &CHUNKER_READS);
    out.extend_from_slice(bytes_input(test, "chunkerSeed")?);
    out.extend_from_slice(bytes_input(test, "vaultId")?);
    out.extend_from_slice(data_key);
    out.extend_from_slice(bytes_input(test, "pattern").unwrap_or_default());
    Some(out)
}

/// The `decompress` target's input for a TV-07 frame given as `frameHead`, `frameZeros` zero
/// bytes and `frameTail`: its `plainLen`, then the frame.
fn zero_run_frame(test: &TestCase) -> Option<Vec<u8>> {
    let zeros = usize::try_from(int_input(test, "frameZeros")?).ok()?;
    let frame = [
        bytes_input(test, "frameHead")?,
        &vec![0; zeros],
        bytes_input(test, "frameTail")?,
    ]
    .concat();
    Some(framed(int_input(test, "plainLen")?, &frame))
}

/// The `index_path` target's input for a TV-21 test: `path`, or `pathPattern` repeated to
/// `pathLength` bytes.
fn path_seed(test: &TestCase) -> Option<Vec<u8>> {
    if let Some(path) = bytes_input(test, "path") {
        return Some(path.to_vec());
    }
    let length = usize::try_from(int_input(test, "pathLength")?).ok()?;
    let pattern = bytes_input(test, "pathPattern")?;
    Some(pattern.iter().copied().cycle().take(length).collect())
}

/// The `pack_header` target's input for a TV-11 test that gives its header CBOR.
fn pack_header_seed(test: &TestCase, cbor: &[u8]) -> Option<Vec<u8>> {
    let kind = u8::try_from(int_input(test, "packKind")?).ok()?;
    let class = u8::try_from(int_input(test, "sizeClass").unwrap_or(18)).ok()?;
    let head = [class.checked_sub(18)?, kind.checked_sub(1)?];
    Some([&head[..], cbor].concat())
}

/// The `table_structure` or `tree_node` seed of a TV-10 test that gives its CBOR.
fn table_seeds(prefix: &str, index: usize, test: &TestCase, cbor: &[u8]) -> Option<Seed> {
    let named = |key: &str| {
        test.inputs.iter().find_map(|(name, input)| match input {
            Input::Text(value) if *name == key => Some(value.as_str()),
            _ => None,
        })
    };
    if matches!(named("structure"), Some("index-entry" | "index-root")) {
        return Some(Seed {
            target: SeedTarget::IndexEntry,
            name: format!("{prefix}-{:04}-entry", index + 1),
            bytes: cbor.to_vec(),
        });
    }
    if let Some(structure) = named("structure") {
        let selector = [
            "blob-ref",
            "manifest-ref",
            "pack-record",
            "located-ref",
            "key-entry",
            "location-entry",
            "gc-candidate",
        ]
        .iter()
        .position(|name| *name == structure)?;
        return Some(Seed {
            target: SeedTarget::TableStructure,
            name: format!("{prefix}-{:04}-structure", index + 1),
            bytes: [&[u8::try_from(selector).ok()?][..], cbor].concat(),
        });
    }
    let kind = [
        "key-table",
        "location",
        "pack-table",
        "index",
        "gc-candidate",
        "snapshot",
    ]
    .iter()
    .position(|name| Some(*name) == named("kind"))?;
    let level = u8::try_from(int_input(test, "level")?).ok()?;
    Some(Seed {
        target: SeedTarget::TreeNode,
        name: format!("{prefix}-{:04}-node", index + 1),
        bytes: [&[u8::try_from(kind).ok()?, level][..], cbor].concat(),
    })
}

/// The `tree_read` seeds: a mode, a key number and edits of a blob byte.
const TREE_READS: [(&str, &[u8]); 12] = [
    ("list", &[0, 0, 0]),
    ("get-first", &[1, 0, 0]),
    ("get-last", &[1, 0x10, 0x00]),
    ("list-edit-root", &[0, 0, 0, 2, 0, 30, 1]),
    ("list-edit-leaf", &[0, 0, 0, 0, 0x01, 0x00, 0x80]),
    ("list-edit-small-leaf", &[0, 0, 0, 1, 0, 40, 4]),
    ("get-edit-root", &[1, 0, 5, 2, 0, 0, 0xff]),
    ("list-edit-twice", &[0, 0, 0, 0, 0, 9, 1, 0, 0, 9, 1]),
    // The tree cut by size (mode bit 1).
    ("sized-list", &[2, 0, 0]),
    ("sized-get-last", &[3, 0x01, 0x40, 0]),
    ("sized-list-edit-root", &[2, 0, 0, 40, 0, 30, 1]),
    ("sized-list-edit-leaf", &[2, 0, 0, 0, 0x01, 0x00, 0x80]),
];

/// The `table_load` seeds: a mode and edits of the located ref of the pack table's root (0) or
/// of the location tree's (1), of a record (2) or of a shard file (3); modes 4 to 7 read a
/// location tree whose inner root has short children in its own pack: the parent's CBOR edited
/// and sealed again (4), the root's located ref edited (5), two shards swapped (6) and the parent
/// laid before (selector 0) or between (1) its children (7).
const TABLE_LOADS: [(&str, &[u8]); 18] = [
    ("intact", &[0]),
    ("table-root-offset", &[0, 0, 0, 0xc0, 1]),
    ("table-root-record", &[0, 0, 0, 0x40, 1]),
    ("location-root-hash", &[1, 0, 0, 0x30, 1]),
    ("location-root-record", &[1, 0, 0, 0xa0, 1]),
    ("record-sequence", &[2, 0, 0, 0x14, 1]),
    ("record-wrap", &[2, 0, 0, 0x60, 1]),
    ("shard-bytes", &[3, 1, 0x00, 0x90, 1]),
    ("shared-unchanged", &[4, 0, 0, 0, 0]),
    ("shared-parent-key", &[4, 0, 0, 10, 1]),
    ("shared-parent-hash", &[4, 0, 0, 40, 1]),
    ("shared-parent-offset", &[4, 0, 0, 0x60, 1]),
    ("shared-parent-count", &[4, 0, 0, 0x90, 4]),
    ("shared-root-offset", &[5, 0, 0, 0xc0, 1]),
    ("shared-root-hash", &[5, 0, 0, 0x30, 1]),
    ("shared-swap", &[6, 0, 0, 0, 0]),
    ("shared-parent-first", &[7, 0, 0, 0, 0]),
    ("shared-parent-between", &[7, 1, 0, 0, 0]),
];

/// The `index_read` seeds: a mode, a pick and edits of a blob byte.
const INDEX_READS: [(&str, &[u8]); 10] = [
    ("walk", &[0, 0, 0]),
    ("get-first", &[1, 0, 0]),
    ("get-missing", &[1, 0x10, 0x00]),
    ("children-root", &[2, 0, 0]),
    ("children-a", &[2, 0, 1]),
    ("walk-a", &[3, 0, 1]),
    ("walk-edit-root", &[0, 0, 0, 2, 0, 30, 1]),
    ("walk-edit-leaf", &[0, 0, 0, 0, 0x01, 0x00, 0x80]),
    ("get-edit-leaf", &[1, 0, 5, 0, 0, 40, 4]),
    ("children-edit-twice", &[2, 0, 0, 1, 0, 9, 1, 1, 0, 9, 1]),
];

/// One request of a script: the operation, the caller (0 mod 6 is another user, 0 mod 11 has no
/// process), two selectors, then the fields. A name or a payload is a 2-byte length and the bytes.
fn script_request(op: u8, who: u8, ino: u8, other: u8, fields: &[u8]) -> Vec<u8> {
    let mut out = vec![op, who, ino, other];
    out.extend_from_slice(fields);
    out
}

fn counted(bytes: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(bytes.len())
        .expect("short")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(bytes);
    out
}

/// Scripts of the kernel's requests: every limit of a name, a path, a size and an offset at its
/// value and one above, the foreign and the processless caller, and the operations in the orders
/// that matter (a write, a flush, a rename, a removal while open).
#[allow(clippy::too_many_lines, reason = "one table of seeds")]
fn fuse_seeds(out: &mut Vec<Seed>) {
    let ok = 1; // a caller that is the owner
    let name = |text: &[u8]| counted(text);
    let mut seeds: Vec<(&str, Vec<u8>)> = vec![
        ("lookup", script_request(0, ok, 1, 0, &name(b"docs"))),
        ("lookup-slash", script_request(0, ok, 1, 0, &name(b"a/b"))),
        ("lookup-dotdot", script_request(0, ok, 1, 0, &name(b".."))),
        ("lookup-empty", script_request(0, ok, 1, 0, &name(b""))),
        ("lookup-nul", script_request(0, ok, 1, 0, &name(b"a\0b"))),
        ("name-255", script_request(0, ok, 1, 0, &name(&[b'n'; 255]))),
        ("name-256", script_request(0, ok, 1, 0, &name(&[b'n'; 256]))),
        ("foreign-user", script_request(0, 6, 1, 0, &name(b"docs"))),
        ("no-process", script_request(0, 11, 1, 0, &name(b"docs"))),
        (
            "getxattr",
            script_request(15, ok, 1, 0, &name(b"security.selinux")),
        ),
        (
            "getxattr-long",
            script_request(15, ok, 1, 0, &name(&[b'x'; 256])),
        ),
        ("listxattr", script_request(16, ok, 1, 0, &[])),
        (
            "symlink",
            script_request(14, ok, 1, 0, &[name(b"l"), name(b"../x")].concat()),
        ),
        (
            "mkdir-rmdir",
            [
                script_request(3, ok, 1, 0, &name(b"d")),
                script_request(5, ok, 1, 0, &name(b"d")),
            ]
            .concat(),
        ),
    ];
    // A file made, written in two places, flushed, renamed and removed while it is open.
    let mut life = script_request(2, ok, 1, 0, &name(b"f"));
    life.extend(script_request(
        9,
        ok,
        0,
        1,
        &[&0u64.to_be_bytes()[..], &name(b"hello")].concat(),
    ));
    life.extend(script_request(
        9,
        ok,
        0,
        1,
        &[&5000u64.to_be_bytes()[..], &name(b"world")].concat(),
    ));
    life.extend(script_request(10, ok, 0, 1, &[]));
    life.extend(script_request(
        6,
        ok,
        1,
        1,
        &[name(b"f"), name(b"g"), vec![0]].concat(),
    ));
    life.extend(script_request(
        8,
        ok,
        0,
        1,
        &[&0u64.to_be_bytes()[..], &[0, 0, 4, 0]].concat(),
    ));
    life.extend(script_request(4, ok, 1, 0, &name(b"g")));
    life.extend(script_request(11, ok, 0, 1, &[]));
    seeds.push(("life-of-a-file", life));
    // Offsets and sizes at their limits.
    let mut limits = script_request(2, ok, 1, 0, &name(b"big"));
    for offset in [
        u64::MAX,
        i64::MAX as u64,
        i64::MAX as u64 - 1,
        1 << 20,
        (1 << 20) - 1,
    ] {
        limits.extend(script_request(
            9,
            ok,
            0,
            1,
            &[&offset.to_be_bytes()[..], &name(b"x")].concat(),
        ));
    }
    for size in [u32::MAX, (1 << 20) + 1, 1 << 20] {
        limits.extend(script_request(
            8,
            ok,
            0,
            1,
            &[&0u64.to_be_bytes()[..], &size.to_be_bytes()[..]].concat(),
        ));
    }
    limits.extend(script_request(12, ok, 1, 3, &u64::MAX.to_be_bytes()));
    seeds.push(("offsets-and-sizes", limits));
    // A listing.
    let mut listing = script_request(2, ok, 1, 0, &name(b"a"));
    listing.extend(script_request(3, ok, 1, 0, &name(b"b")));
    listing.extend(script_request(13, ok, 1, 0, &[]));
    seeds.push(("listing", listing));
    for (label, bytes) in seeds {
        out.push(Seed {
            target: SeedTarget::FuseRequest,
            name: format!("fuse-{label}"),
            bytes,
        });
    }
}

/// A request of the root helper as the protocol of format spec text and the threat model gives it
/// (version 1, operation, user, group, path length, path), written here, and mount tables.
fn helper_request_bytes(
    version: u8,
    op: u8,
    user: u32,
    group: u32,
    path: &[u8],
    length: u16,
) -> Vec<u8> {
    let mut out = vec![0, version, op];
    out.extend_from_slice(&user.to_be_bytes());
    out.extend_from_slice(&group.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(path);
    out
}

fn helper_seeds(out: &mut Vec<Seed>) {
    let exact = |path: &[u8]| u16::try_from(path.len()).expect("short");
    let long_ok = [b"/".to_vec(), vec![b'a'; 4095]].concat();
    let long_bad = [b"/".to_vec(), vec![b'a'; 4096]].concat();
    let table = b"\x01\
97 24 0:50 / /home/u/vault rw,nosuid,nodev,relatime shared:55 - fuse.crypthix crypthix rw,user_id=1000,group_id=100,default_permissions\n\
98 24 0:51 / /home/u/my\\040vault rw,nosuid - fuse.crypthix crypthix rw,user_id=10000,group_id=100\n\
99 24 0:52 / /home/v/s rw - fuse.sshfs u@h:/ rw,user_id=1000\n\
garbage\n";
    let mut seeds: Vec<(&str, Vec<u8>)> = vec![
        (
            "mount",
            helper_request_bytes(1, 1, 1000, 100, b"/home/u/vault", 13),
        ),
        (
            "unmount",
            helper_request_bytes(1, 2, 1000, 100, b"/home/u/vault", 13),
        ),
        (
            "path-4096",
            helper_request_bytes(1, 1, 1000, 100, &long_ok, exact(&long_ok)),
        ),
        (
            "path-4097",
            helper_request_bytes(1, 1, 1000, 100, &long_bad, exact(&long_bad)),
        ),
        ("user-0", helper_request_bytes(1, 1, 0, 100, b"/a", 2)),
        ("group-0", helper_request_bytes(1, 1, 1000, 0, b"/a", 2)),
        ("version-2", helper_request_bytes(2, 1, 1000, 100, b"/a", 2)),
        (
            "operation-3",
            helper_request_bytes(1, 3, 1000, 100, b"/a", 2),
        ),
        ("relative", helper_request_bytes(1, 1, 1000, 100, b"a/b", 3)),
        (
            "dotdot",
            helper_request_bytes(1, 1, 1000, 100, b"/a/../b", 7),
        ),
        (
            "double-slash",
            helper_request_bytes(1, 1, 1000, 100, b"/a//b", 5),
        ),
        ("nul", helper_request_bytes(1, 1, 1000, 100, b"/a\0b", 4)),
        (
            "short-length",
            helper_request_bytes(1, 1, 1000, 100, b"/home/u/vault", 12),
        ),
        (
            "long-length",
            helper_request_bytes(1, 1, 1000, 100, b"/home/u/vault", 14),
        ),
        ("empty", vec![0]),
        ("mount-table", table.to_vec()),
    ];
    for (label, bytes) in seeds.drain(..) {
        out.push(Seed {
            target: SeedTarget::HelperRequest,
            name: format!("helper-{label}"),
            bytes,
        });
    }
}

/// The seeds of the `admin_details` target: the details of an approval, of a refused attempt and
/// of a deny summary, written by hand as canonical CBOR, each limit at its value and one over,
/// and the unknown keys that must be refused or ignored.
#[allow(clippy::too_many_lines, reason = "one table of seeds")]
fn admin_seeds(out: &mut Vec<Seed>) {
    // A byte string of 32 bytes: head 0x58 0x20, then the bytes.
    let hash = |b: &mut Vec<u8>, key: u8, fill: u8| {
        b.extend_from_slice(&[key, 0x58, 0x20]);
        b.extend_from_slice(&[fill; 32]);
    };
    // {-1 action, -2 presence, -3 uid 1000, -4 program, [-5 answer, -6 program, -7 path,
    // -8 operation, -9 policy]}
    let record = |action: u8, presence: u8, full: bool| {
        let mut b = vec![
            0xa0 | if full { 9 } else { 4 },
            0x20,
            action,
            0x21,
            presence,
        ];
        b.extend_from_slice(&[0x22, 0x19, 0x03, 0xe8]);
        hash(&mut b, 0x23, 1);
        if full {
            b.extend_from_slice(&[0x24, 2]);
            hash(&mut b, 0x25, 2);
            hash(&mut b, 0x26, 3);
            b.extend_from_slice(&[0x27, 5]);
            hash(&mut b, 0x28, 4);
        }
        b
    };
    // {-1 1, -2 program, -3 path, -4 operation, -5 count, -6 since, -7 until, -8 [tree]}
    let summary = |members: u8| {
        let mut b = vec![0xa8, 0x20, 1];
        hash(&mut b, 0x21, 5);
        hash(&mut b, 0x22, 6);
        b.extend_from_slice(&[0x23, 3, 0x24, 4, 0x25, 1, 0x26, 2, 0x27, 0x80 | members]);
        for _ in 0..members {
            b.extend_from_slice(&[0x58, 0x20]);
            b.extend_from_slice(&[7; 32]);
        }
        b
    };
    // The same maps with one pair more: -13 (critical) at the end, or 11 (ordinary) at the front.
    // (-11 and -12 are the tainted projects of an agent taint or review.)
    let with = |bytes: &[u8], front: bool| {
        let mut b = vec![bytes[0] + 1];
        if front {
            b.extend_from_slice(&[0x0b, 1]);
            b.extend_from_slice(&bytes[1..]);
        } else {
            b.extend_from_slice(&bytes[1..]);
            b.extend_from_slice(&[0x2c, 1]);
        }
        b
    };
    // {-1 action 10 or 11, -2 presence, -3 uid 1000, -4 program, -11 [chains of `hashes` hashes,
    // one per entry of `chains`], [-12 1]}: an agent taint or review (M-24).
    let taint = |action: u8, presence: u8, chains: &[usize], whole: bool| {
        let mut b = vec![0xa0 | (5 + u8::from(whole)), 0x20, action, 0x21, presence];
        b.extend_from_slice(&[0x22, 0x19, 0x03, 0xe8]);
        hash(&mut b, 0x23, 1);
        b.push(0x2a);
        // Heads of 0 to 23 items are one byte; 24 and up would need two, which no limit here does.
        b.push(0x80 | u8::try_from(chains.len()).expect("a short array"));
        for (n, hashes) in chains.iter().enumerate() {
            b.push(0x80 | u8::try_from(*hashes).expect("a short array"));
            for _ in 0..*hashes {
                b.extend_from_slice(&[0x58, 0x20]);
                b.extend_from_slice(&[8 + u8::try_from(n).expect("a short list"); 32]);
            }
        }
        if whole {
            b.extend_from_slice(&[0x2b, 1]);
        }
        b
    };
    // The record with the keys of E17 after it: -13 snapshot_seq, -14 pending number, -15 windows
    // (`tail` is the encoded pairs, `pairs` how many).
    let lock = |action: u8, presence: u8, pairs: u8, tail: &[u8]| {
        let mut b = record(action, presence, false);
        b[0] += pairs;
        b.extend_from_slice(tail);
        b
    };
    // {-1 snapshot 7, -2 scope, -3 presence, -4 changes 500, -5 collisions 2, -6 kept 40,
    // -7 flagged, -8 [hashes], [-9 offender], [-10 pinned 9]}: a restore entry (kind 12, U3).
    let restore = |scope: u8, presence: u8, flagged: u8, fills: &[u8], whole: bool| {
        let mut b = vec![0xa0 | (8 + 2 * u8::from(whole))];
        b.extend_from_slice(&[0x20, 7, 0x21, scope, 0x22, presence]);
        b.extend_from_slice(&[
            0x23, 0x19, 0x01, 0xf4, 0x24, 2, 0x25, 0x18, 40, 0x26, flagged,
        ]);
        b.push(0x27);
        match u8::try_from(fills.len()) {
            Ok(n) if n < 24 => b.push(0x80 | n),
            Ok(n) => b.extend_from_slice(&[0x98, n]),
            Err(_) => unreachable!("a short list"),
        }
        for fill in fills {
            b.extend_from_slice(&[0x58, 0x20]);
            b.extend_from_slice(&[*fill; 32]);
        }
        if whole {
            hash(&mut b, 0x28, 9);
            b.extend_from_slice(&[0x29, 9]);
        }
        b
    };
    // {-1 1, -2 trigger, -3 offender, -4 first anomaly, -5 alerts, [-6 clean 3], [-7 pinned 5]}
    // and {-1 2, -2 incident 40, -3 presence, -4 actions, -5 [entries]}: an incident entry
    // (kind 11, A15), opened or closed.
    let incident_open = |trigger: u8, with_snapshots: bool| {
        let mut b = vec![0xa0 | (5 + 2 * u8::from(with_snapshots))];
        b.extend_from_slice(&[0x20, 1, 0x21, trigger]);
        hash(&mut b, 0x22, 9);
        b.extend_from_slice(&[0x23, 0x1a, 0x65, 0x53, 0xf1, 0x00, 0x24, 4]);
        if with_snapshots {
            b.extend_from_slice(&[0x25, 3, 0x26, 5]);
        }
        b
    };
    let incident_close = |presence: u8, actions: u8, entries: &[u8]| {
        let mut b = vec![
            0xa5, 0x20, 2, 0x21, 0x18, 40, 0x22, presence, 0x23, actions, 0x24,
        ];
        match u8::try_from(entries.len()) {
            Ok(n) if n < 24 => b.push(0x80 | n),
            Ok(n) => b.extend_from_slice(&[0x98, n]),
            Err(_) => unreachable!("a short list"),
        }
        for entry in entries {
            b.extend_from_slice(&[0x18, *entry]);
        }
        b
    };
    let full = record(3, 1, true);
    let tree = summary(16);
    for (name, bytes) in [
        ("approval", full.clone()),
        ("once-no-presence", record(9, 0, false)),
        ("unknown-action", record(22, 1, false)),
        ("guard-settings", record(16, 1, false)),
        ("tpm-enrol", record(17, 1, false)),
        ("tpm-remove", record(18, 2, false)),
        ("tpm-reseal", record(19, 1, false)),
        ("notify-config", record(20, 1, false)),
        ("notify-key", record(21, 1, false)),
        ("taint-set", taint(10, 0, &[1, 2], false)),
        ("taint-review-empty", taint(11, 1, &[], false)),
        ("taint-whole-vault", taint(10, 0, &[], true)),
        ("taint-16-projects", taint(10, 0, &[1; 16], false)),
        ("taint-17-projects", taint(10, 0, &[1; 17], false)),
        ("taint-4-hashes", taint(10, 0, &[4], false)),
        ("taint-5-hashes", taint(10, 0, &[5], false)),
        ("taint-on-an-approval", {
            let mut b = taint(10, 0, &[1], false);
            b[2] = 3;
            b
        }),
        ("taint-action-without-a-set", record(10, 0, false)),
        ("unknown-presence", record(3, 3, false)),
        ("record-unknown-critical", with(&full, false)),
        ("record-unknown-ordinary", with(&full, true)),
        ("summary", summary(0)),
        ("summary-tree-16", tree.clone()),
        ("summary-tree-17", summary(17)),
        ("summary-unknown-critical", with(&tree, false)),
        ("summary-unknown-ordinary", with(&tree, true)),
        ("empty-map", vec![0xa0]),
        // The set of canaries, kind 8 subtype 2: none, two, 32 (the cap), 33, out of order.
        ("canary-set-empty", vec![0xa2, 0x20, 2, 0x21, 0x80]),
        ("canary-set-2", canary_set(&[1, 2])),
        ("canary-set-32", canary_set(&(1..=32).collect::<Vec<u8>>())),
        ("canary-set-33", canary_set(&(1..=33).collect::<Vec<u8>>())),
        ("canary-set-unsorted", canary_set(&[2, 1])),
        // The guard's state, kind 8 subtype 3: none, 32 (the cap), 33, out of order, a start of 0.
        ("guard-state-empty", guard_state(1_800_000_000, &[])),
        (
            "guard-state-32",
            guard_state(1_800_000_000, &(1..=32).collect::<Vec<u8>>()),
        ),
        (
            "guard-state-33",
            guard_state(1_800_000_000, &(1..=33).collect::<Vec<u8>>()),
        ),
        ("guard-state-unsorted", guard_state(1_800_000_000, &[2, 1])),
        ("guard-state-zero-start", guard_state(0, &[1])),
        // Actions 6, 12, 13 and 14 with the keys -13, -14 and -15 at their values.
        ("snapshot-delete", lock(6, 1, 2, &[0x2c, 3, 0x2d, 5])),
        ("snapshot-unpin", lock(12, 2, 2, &[0x2c, 3, 0x2d, 5])),
        (
            "snapshot-largest",
            lock(
                12,
                1,
                2,
                &[
                    0x2c, 0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x2d, 0x1b, 0xff,
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                ],
            ),
        ),
        (
            "retention-three-windows",
            lock(13, 1, 2, &[0x2d, 5, 0x2e, 0x83, 1, 0, 2]),
        ),
        (
            "retention-two-windows",
            lock(13, 1, 2, &[0x2d, 5, 0x2e, 0x82, 1, 0]),
        ),
        (
            "retention-four-windows",
            lock(13, 1, 2, &[0x2d, 5, 0x2e, 0x84, 1, 0, 2, 3]),
        ),
        ("backend-retention", lock(14, 0, 0, &[])),
        ("snapshot-text", lock(6, 1, 1, &[0x2c, 0x41, 3])),
        // The restore entry of a rollback, kind 12: none flagged, one, 32 (the cap), 33, out of
        // order, fewer hashes than the count, a scope or presence not named, the whole vault.
        // The incident entry, kind 11: opened by a freeze with snapshots and by alerts without,
        // closed with entries, with 16 (the cap) and 17, out of order, with no presence.
        ("incident-open-freeze", incident_open(1, true)),
        ("incident-open-alerts", incident_open(2, false)),
        ("incident-open-trigger-3", incident_open(3, true)),
        ("incident-close", incident_close(1, 9, &[41, 43])),
        (
            "incident-close-16-entries",
            incident_close(2, 15, &(41..=56).collect::<Vec<u8>>()),
        ),
        (
            "incident-close-17-entries",
            incident_close(2, 15, &(41..=57).collect::<Vec<u8>>()),
        ),
        ("incident-close-unsorted", incident_close(1, 1, &[43, 41])),
        ("incident-close-no-presence", incident_close(0, 1, &[41])),
        ("restore-none-flagged", restore(1, 1, 0, &[], false)),
        ("restore-one-flagged", restore(1, 2, 1, &[1], false)),
        (
            "restore-32-flagged",
            restore(1, 1, 32, &(1..=32).collect::<Vec<u8>>(), false),
        ),
        (
            "restore-33-flagged",
            restore(1, 1, 33, &(1..=33).collect::<Vec<u8>>(), false),
        ),
        ("restore-unsorted", restore(1, 1, 2, &[2, 1], false)),
        ("restore-count-short", restore(1, 1, 2, &[1, 2, 3], false)),
        ("restore-scope-3", restore(3, 1, 0, &[], false)),
        ("restore-no-presence", restore(1, 0, 0, &[], false)),
        ("restore-whole-vault", restore(2, 1, 1, &[1], true)),
        (
            "restore-unknown-critical",
            with(&restore(1, 1, 0, &[], false), false),
        ),
        (
            "restore-unknown-ordinary",
            with(&restore(1, 1, 0, &[], false), true),
        ),
    ] {
        out.push(Seed {
            target: SeedTarget::AdminDetails,
            name: format!("admin-{name}"),
            bytes,
        });
    }
}

/// The details of a set of canaries: `{-1 2, -2 [hashes]}`, one hash of 32 equal bytes for each
/// fill byte.
fn canary_set(fills: &[u8]) -> Vec<u8> {
    let mut b = vec![0xa2, 0x20, 2, 0x21];
    match u8::try_from(fills.len()) {
        Ok(n) if n < 24 => b.push(0x80 | n),
        Ok(n) => b.extend_from_slice(&[0x98, n]),
        Err(_) => {}
    }
    for fill in fills {
        b.extend_from_slice(&[0x58, 0x20]);
        b.extend_from_slice(&[*fill; 32]);
    }
    b
}

/// The details of the guard's state: `{-1 3, -2 started, -3 [hashes]}`.
fn guard_state(started: u32, fills: &[u8]) -> Vec<u8> {
    let mut b = vec![0xa3, 0x20, 3, 0x21];
    if let Ok(small @ 0..=23) = u8::try_from(started) {
        b.push(small);
    } else {
        b.push(0x1a);
        b.extend_from_slice(&started.to_be_bytes());
    }
    b.push(0x22);
    match u8::try_from(fills.len()) {
        Ok(n) if n < 24 => b.push(0x80 | n),
        Ok(n) => b.extend_from_slice(&[0x98, n]),
        Err(_) => {}
    }
    for fill in fills {
        b.extend_from_slice(&[0x58, 0x20]);
        b.extend_from_slice(&[*fill; 32]);
    }
    b
}

/// The binary messages of the admin channel between the daemon's two processes, each valid and
/// cut or padded by a byte.
fn admin_channel_seeds(out: &mut Vec<Seed>) {
    // The messages of the admin channel between the daemon's two processes are binary: the four
    // that carry an agent's taint, a review and the feed, each valid and cut or padded by a byte.
    let be32 = |n: u32| n.to_be_bytes().to_vec();
    let mut feed = vec![11];
    feed.extend(be32(1000));
    feed.extend_from_slice(&[0, 11]);
    feed.extend_from_slice(b"claude-code");
    let mut review = vec![10];
    review.extend(be32(1000));
    review.extend(be32(4242));
    review.push(1);
    review.extend_from_slice(&7u64.to_be_bytes());
    let mut prepare_policy = vec![12];
    prepare_policy.extend(be32(1000));
    prepare_policy.extend(be32(4242));
    prepare_policy.extend_from_slice(&[0, 9]);
    prepare_policy.extend_from_slice(b"[[agent]]");
    let mut commit_policy = vec![13];
    commit_policy.extend(be32(1000));
    let mut rules = vec![14];
    rules.extend(be32(1000));
    let mut prepare_revoke = vec![15];
    prepare_revoke.extend(be32(1000));
    prepare_revoke.extend(be32(4242));
    prepare_revoke.extend(be32(3));
    prepare_revoke.extend_from_slice(&[0xab; 32]);
    let mut restore = vec![9];
    restore.extend(be32(1000));
    restore.extend_from_slice(&[0, 4, 1, 2, 3, 4]);
    let mut taint = vec![8];
    taint.extend(be32(1000));
    let mut guard_set = vec![16];
    guard_set.extend(be32(1000));
    guard_set.extend(be32(2));
    guard_set.extend_from_slice(&[1; 32]);
    guard_set.extend_from_slice(&[2; 32]);
    let mut guard_set_over = vec![16];
    guard_set_over.extend(be32(1000));
    guard_set_over.extend(be32(33));
    guard_set_over.extend_from_slice(&[1; 33 * 32]);
    let mut state = vec![18];
    state.extend(be32(1000));
    state.extend_from_slice(&1_800_000_000_u64.to_be_bytes());
    state.extend(be32(1));
    state.extend_from_slice(&[3; 32]);
    let mut state_over = vec![18];
    state_over.extend(be32(1000));
    state_over.extend_from_slice(&1_800_000_000_u64.to_be_bytes());
    state_over.extend(be32(33));
    state_over.extend_from_slice(&[3; 33 * 32]);
    // The mount's observation of a write for the decider: tag 5, pid, uid, gid, blocks, high, a
    // flag, then the path; and one that claims more high blocks than blocks.
    let mut observe = vec![5];
    for number in [10_u32, 1000, 1000, 8, 2] {
        observe.extend(be32(number));
    }
    observe.extend_from_slice(&[1, 0, 1, b'a']);
    let mut observe_lie = observe.clone();
    observe_lie[17..21].copy_from_slice(&9_u32.to_be_bytes());
    let mut api_touch = vec![20];
    api_touch.extend(be32(1000));
    api_touch.extend(be32(4242));
    api_touch.extend_from_slice(&[9; 32]);
    api_touch.push(1);
    let mut api_touch_zero = api_touch.clone();
    *api_touch_zero.last_mut().expect("a byte") = 0;
    let mut learning = vec![19];
    learning.extend(be32(1000));
    let mut guard_status = vec![17];
    guard_status.extend(be32(1000));
    for (name, bytes) in playbook_message_seeds().into_iter().chain([
        ("guard-set", guard_set),
        ("guard-set-over", guard_set_over),
        ("guard-status", guard_status),
        ("guard-state", state),
        ("guard-state-over", state_over),
        ("guard-learning", learning),
        ("guard-api-touch", api_touch),
        ("guard-api-touch-zero", api_touch_zero),
        ("observe-write", observe),
        ("observe-write-high-over-blocks", observe_lie),
        ("feed", feed),
        ("review", review),
        ("prepare-policy", prepare_policy),
        ("commit-policy", commit_policy),
        ("rules", rules),
        ("prepare-revoke", prepare_revoke),
        ("register-scope", register_scope_seed()),
        ("restore", restore),
        ("taint", taint),
    ]) {
        let mut long = bytes.clone();
        long.push(0);
        let cut = bytes[..bytes.len() - 1].to_vec();
        for (kind, bytes) in [("", bytes), ("-long", long), ("-cut", cut)] {
            out.push(Seed {
                target: SeedTarget::ApiMessage,
                name: format!("api-admin-{name}{kind}"),
                bytes,
            });
        }
    }
}

/// The admin channel's registration of a launcher scope (code 29): the user, the process that
/// asked, the inode and the control group's path.
fn register_scope_seed() -> Vec<u8> {
    let mut register_scope = vec![29];
    register_scope.extend_from_slice(&1000_u32.to_be_bytes());
    register_scope.extend_from_slice(&4242_u32.to_be_bytes());
    register_scope.extend_from_slice(&5u64.to_be_bytes());
    register_scope.extend_from_slice(&[0, 31]);
    register_scope.extend_from_slice(b"/a/crypthix-agent-codex-1.scope");
    register_scope
}

/// The admin channel's messages of the response playbook (A8): an unfreeze of one tree, a new
/// guard.toml, the accepted hash, a withdrawal of a program's approvals and the status.
fn playbook_message_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let be32 = |n: u32| n.to_be_bytes().to_vec();
    let mut unfreeze = vec![21];
    unfreeze.extend(be32(1000));
    unfreeze.extend(be32(4242));
    unfreeze.push(1);
    unfreeze.extend_from_slice(&[6; 32]);
    unfreeze.push(1);
    let mut prepare_guard = vec![22];
    prepare_guard.extend(be32(1000));
    prepare_guard.extend(be32(4242));
    prepare_guard.extend_from_slice(&[0, 10]);
    prepare_guard.extend_from_slice(b"[playbook]");
    let mut guard_config = vec![23];
    guard_config.extend(be32(1000));
    guard_config.push(1);
    guard_config.extend_from_slice(&[2; 32]);
    let mut withdraw = vec![24];
    withdraw.extend(be32(1000));
    withdraw.extend_from_slice(&[5; 32]);
    let mut playbook_status = vec![25];
    playbook_status.extend(be32(1000));
    vec![
        ("unfreeze", unfreeze),
        ("prepare-guard", prepare_guard),
        ("guard-config", guard_config),
        ("prepare-withdraw", withdraw),
        ("playbook-status", playbook_status),
    ]
}

/// The seeds of the API target: the requests, the answers a caller reads and the messages between
/// the daemon's two processes.
fn api_seeds(out: &mut Vec<Seed>) {
    for (name, text) in API_MESSAGES {
        out.push(Seed {
            target: SeedTarget::ApiMessage,
            name: format!("api-{name}"),
            bytes: text.as_bytes().to_vec(),
        });
    }
    admin_channel_seeds(out);
    // Each limit of the API reader at its value and one above (depth 4 and 5, 16 and 17 members,
    // strings of 4,096 and 4,097 bytes): random fuzzing rarely lands on an exact length.
    let path = |n: usize| format!(r#"{{"id":1,"method":"get","path":"{}"}}"#, "a".repeat(n));
    let section = |n: usize| {
        format!(
            r#"{{"id":1,"method":"agent_add","section":"{}"}}"#,
            "a".repeat(n)
        )
    };
    let members = |n: usize| {
        let extra: Vec<String> = (0..n - 2).map(|i| format!(r#""k{i}":1"#)).collect();
        format!(r#"{{"id":1,"method":"status",{}}}"#, extra.join(","))
    };
    for (name, text) in [
        (
            "depth-4",
            r#"{"id":1,"method":"status","a":{"b":{"c":{}}}}"#.to_owned(),
        ),
        ("members-16", members(16)),
        ("members-17", members(17)),
        ("string-4096", path(4096)),
        ("string-4097", path(4097)),
        ("section-4096", section(4096)),
        ("section-4097", section(4097)),
    ] {
        out.push(Seed {
            target: SeedTarget::ApiMessage,
            name: format!("api-{name}"),
            bytes: text.into_bytes(),
        });
    }
    // The answers a caller reads: a success, a failure, and what is not an answer.
    for (name, text) in [
        (
            "answer-ok",
            r#"{"id":1,"ok":true,"result":{"a":1,"b":"x","c":true}}"#,
        ),
        (
            "answer-failure",
            r#"{"id":2,"ok":false,"error":{"code":"locked","message":"m"}}"#,
        ),
        ("answer-no-result", r#"{"id":3,"ok":true}"#),
        (
            "answer-wrong-type",
            r#"{"id":4,"ok":false,"error":{"code":1,"message":"m"}}"#,
        ),
    ] {
        out.push(Seed {
            target: SeedTarget::ApiMessage,
            name: format!("api-{name}"),
            bytes: text.as_bytes().to_vec(),
        });
    }
    internal_seeds(out);
}

/// The messages between the daemon's two processes, as seeds of the API target.
fn internal_seeds(out: &mut Vec<Seed>) {
    // The messages between the daemon's two processes (version 2, big-endian lengths): a request
    // is version, user (4), group (4), process (4), its start time (8), operation, flag, answer
    // (1), prompt (8), path length (2) and path; a reply is ok, code and
    // message (each a 2-byte length and text), the number of fields and each field as key length,
    // key, kind (0 text with a 2-byte length, 1 number of 8 bytes, 2 flag of 1 byte).
    let request = |op: u8, flag: u8, path: &str| {
        let mut b = vec![2_u8];
        b.extend_from_slice(&1000_u32.to_be_bytes());
        b.extend_from_slice(&1000_u32.to_be_bytes());
        b.extend_from_slice(&4242_u32.to_be_bytes());
        b.extend_from_slice(&987_654_u64.to_be_bytes());
        b.push(op);
        b.push(flag);
        b.push(0);
        b.extend_from_slice(&0_u64.to_be_bytes());
        b.extend_from_slice(&u16::try_from(path.len()).expect("short").to_be_bytes());
        b.extend_from_slice(path.as_bytes());
        b
    };
    let text = |b: &mut Vec<u8>, t: &str| {
        b.extend_from_slice(&u16::try_from(t.len()).expect("short").to_be_bytes());
        b.extend_from_slice(t.as_bytes());
    };
    // An answer to a prompt: operation 13, polkit flag, the answer's code and the prompt's number.
    let approve = |answer: u8, id: u64| {
        let mut b = request(13, 1, "");
        let at = b.len() - 2 - 8 - 1;
        b[at] = answer;
        b[at + 1..at + 9].copy_from_slice(&id.to_be_bytes());
        b
    };
    // An incident request: its number rides in the same eight bytes as a prompt's.
    let incident = |op: u8, flag: u8, number: u64| {
        let mut b = request(op, flag, "");
        let at = b.len() - 2 - 8;
        b[at..at + 8].copy_from_slice(&number.to_be_bytes());
        b
    };
    let mut success = vec![1_u8];
    text(&mut success, "");
    text(&mut success, "");
    success.push(3);
    success.extend_from_slice(&[1, b'a', 0]);
    text(&mut success, "x");
    success.extend_from_slice(&[1, b'b', 1]);
    success.extend_from_slice(&u64::MAX.to_be_bytes());
    success.extend_from_slice(&[1, b'c', 2, 1]);
    let mut failure = vec![0_u8];
    text(&mut failure, "damage");
    text(&mut failure, "a check failed");
    failure.push(0);
    // An agent scope: operation 49, the scope's path and the inode in the number field.
    let scope = |id: u64| {
        let path = "/a/crypthix-agent-codex-1.scope";
        let mut b = request(49, 0, path);
        let at = b.len() - path.len() - 2 - 8;
        b[at..at + 8].copy_from_slice(&id.to_be_bytes());
        b
    };
    for (name, bytes) in [
        ("internal-incident-list", request(34, 0, "")),
        ("internal-incident-list-flag", request(34, 1, "")),
        ("internal-incident-show", incident(35, 0, 40)),
        ("internal-incident-show-zero", incident(35, 0, 0)),
        ("internal-incident-close-polkit", incident(36, 1, 41)),
        ("internal-incident-rotate", incident(37, 0, 41)),
        ("internal-incident-revoke-polkit", incident(38, 1, 41)),
        ("internal-agent-scope", scope(12)),
        ("internal-agent-scope-id-at-max", scope(i64::MAX as u64)),
        (
            "internal-agent-scope-id-over-max",
            scope(i64::MAX as u64 + 1),
        ),
        ("internal-put", request(4, 1, "a/b")),
        ("internal-status", request(1, 0, "")),
        ("internal-approve-always", approve(2, 7)),
        ("internal-approve-unknown-answer", approve(4, 7)),
        ("internal-agent-add", request(16, 1, "[[agent]]")),
        ("internal-agent-add-no-section", request(16, 0, "")),
        ("internal-rules", request(17, 0, "")),
        ("internal-revoke", request(18, 0, &"ab".repeat(32))),
        ("internal-revoke-short-hash", request(18, 0, "abab")),
        ("internal-path-4096", request(5, 0, &"p".repeat(4096))),
        ("internal-path-4097", request(5, 0, &"p".repeat(4097))),
        ("internal-reply-ok", success),
        ("internal-reply-failure", failure),
    ] {
        out.push(Seed {
            target: SeedTarget::ApiMessage,
            name: format!("api-{name}"),
            bytes,
        });
    }
}

/// The seeds that no vector gives: edits of sealed trees, configs, signed messages and ID texts.
fn fixed_seeds() -> Vec<Seed> {
    let mut out = Vec::new();
    for (name, bytes) in TREE_READS {
        out.push(Seed {
            target: SeedTarget::TreeRead,
            name: format!("tv-10-tree-{name}"),
            bytes: bytes.to_vec(),
        });
    }
    for (name, bytes) in INDEX_READS {
        out.push(Seed {
            target: SeedTarget::IndexRead,
            name: format!("tv-21-read-{name}"),
            bytes: bytes.to_vec(),
        });
    }
    for (name, bytes) in TABLE_LOADS {
        out.push(Seed {
            target: SeedTarget::TableLoad,
            name: format!("tv-10-load-{name}"),
            bytes: bytes.to_vec(),
        });
    }
    for (name, text) in CONFIGS {
        out.push(Seed {
            target: SeedTarget::Config,
            name: format!("config-{name}"),
            bytes: text.as_bytes().to_vec(),
        });
    }
    for (name, hex) in SIGNED {
        out.push(Seed {
            target: SeedTarget::Signed,
            name: format!("signed-{name}"),
            bytes: crate::pre::h(hex),
        });
    }
    for (name, text) in ID_TEXTS {
        out.push(Seed {
            target: SeedTarget::IdText,
            name: format!("id-{name}"),
            bytes: text.as_bytes().to_vec(),
        });
    }
    api_seeds(&mut out);
    fuse_seeds(&mut out);
    helper_seeds(&mut out);
    admin_seeds(&mut out);
    guard_toml_seeds(&mut out);
    notifier_link_seeds(&mut out);
    notice_decode_seeds(&mut out);
    webhook_text_seeds(&mut out);
    inspector_request_seeds(&mut out);
    for (name, text) in CLI_ARGS {
        out.push(Seed {
            target: SeedTarget::CliArgs,
            name: format!("cli-{name}"),
            bytes: text.as_bytes().to_vec(),
        });
    }
    out
}

/// The inspector's request (R-160): a file code and a process ID in big-endian, five bytes,
/// written by hand here: each of the six files, the process ID at 1, at `i32::MAX` and one over,
/// 0 and the largest, a code that names no file, and lengths either side of five.
fn inspector_request_seeds(out: &mut Vec<Seed>) {
    let request = |code: u8, pid: u32| [vec![code], pid.to_be_bytes().to_vec()].concat();
    let mut seeds: Vec<(String, Vec<u8>)> =
        ["exe", "environ", "ns-mnt", "ns-pid", "ns-user", "fd0"]
            .iter()
            .zip(0_u8..)
            .map(|(name, code)| (format!("file-{name}"), request(code, 4242)))
            .collect();
    seeds.extend([
        ("pid-1".to_owned(), request(0, 1)),
        ("pid-max".to_owned(), request(0, 0x7fff_ffff)),
        ("pid-over-max".to_owned(), request(0, 0x8000_0000)),
        ("pid-0".to_owned(), request(0, 0)),
        ("pid-largest".to_owned(), request(0, u32::MAX)),
        ("code-6".to_owned(), request(6, 4242)),
        ("code-255".to_owned(), request(255, 4242)),
        ("empty".to_owned(), Vec::new()),
        ("one-byte".to_owned(), vec![0]),
        ("four-bytes".to_owned(), vec![0, 0, 0, 1]),
        ("six-bytes".to_owned(), [request(0, 4242), vec![0]].concat()),
        (
            "two-requests".to_owned(),
            [request(0, 4242), request(1, 4242)].concat(),
        ),
        ("sixty-four-bytes".to_owned(), vec![1; 64]),
    ]);
    for (name, bytes) in seeds {
        out.push(Seed {
            target: SeedTarget::InspectorRequest,
            name: format!("inspector-{name}"),
            bytes,
        });
    }
}

/// The frames of the notifier link (M-164): a length of four bytes and a body, at 0, 1 and the
/// limit of 24 KiB and one over, two frames in a row, and streams that are cut or claim a length
/// far past the limit. The bodies are the one-byte messages of the wire (a status question, a
/// done reply with a count, a refusal) written by hand here, not by the code under test.
fn notifier_link_seeds(out: &mut Vec<Seed>) {
    let frame = |body: &[u8]| {
        let length = u32::try_from(body.len()).expect("short");
        [length.to_be_bytes().to_vec(), body.to_vec()].concat()
    };
    let limit: u32 = 24 * 1024;
    let seeds: Vec<(&str, Vec<u8>)> = vec![
        ("empty-stream", Vec::new()),
        ("empty-frame", frame(&[])),
        ("one-byte", frame(&[0])),
        ("status-question", frame(&[3])),
        ("done-reply", frame(&[1, 1])),
        ("refused-reply", frame(&[3])),
        ("two-frames", [frame(&[3]), frame(&[1, 2])].concat()),
        ("at-the-limit", frame(&vec![3; limit as usize])),
        (
            "one-over-the-limit",
            [(limit + 1).to_be_bytes().to_vec(), vec![3; 8]].concat(),
        ),
        ("two-to-the-24", vec![1, 0, 0, 0]),
        ("largest-length", vec![255, 255, 255, 255]),
        ("cut-header", vec![0, 0, 1]),
        (
            "cut-body",
            [10_u32.to_be_bytes().to_vec(), vec![3; 3]].concat(),
        ),
        (
            "frame-then-cut",
            [frame(&[3]), 7_u32.to_be_bytes().to_vec()].concat(),
        ),
    ];
    for (name, bytes) in seeds {
        out.push(Seed {
            target: SeedTarget::NotifierLink,
            name: format!("notifier-{name}"),
            bytes,
        });
    }
}

/// A CBOR unsigned integer in its shortest form (RFC 8949), written by hand here.
fn cbor_uint(major: u8, n: u64) -> Vec<u8> {
    let head = major << 5;
    match n {
        0..=23 => vec![head | u8::try_from(n).expect("small")],
        24..=0xff => vec![head | 0x18, u8::try_from(n).expect("a byte")],
        0x100..=0xffff => [
            vec![head | 0x19],
            u16::try_from(n).expect("two").to_be_bytes().to_vec(),
        ]
        .concat(),
        0x1_0000..=0xffff_ffff => [
            vec![head | 0x1a],
            u32::try_from(n).expect("four").to_be_bytes().to_vec(),
        ]
        .concat(),
        _ => [vec![head | 0x1b], n.to_be_bytes().to_vec()].concat(),
    }
}

/// A stored notice as the outbox writes it: the map `{1 kind, 2 time, 3 count, 4 [32-byte
/// hashes], 5 incident}` with the last key left out for none. `extra` is a further key and value,
/// already encoded, for the shapes the reader must refuse.
fn notice_bytes(
    kind: u64,
    time: u64,
    count: u64,
    programs: &[[u8; 32]],
    incident: Option<u64>,
    extra: &[u8],
) -> Vec<u8> {
    let entries = 4 + usize::from(incident.is_some()) + usize::from(!extra.is_empty());
    let mut out = vec![0xa0 | u8::try_from(entries).expect("few")];
    for (key, value) in [
        (1, cbor_uint(0, kind)),
        (2, cbor_uint(0, time)),
        (3, cbor_uint(0, count)),
    ] {
        out.push(key);
        out.extend(value);
    }
    out.push(4);
    out.extend(cbor_uint(4, programs.len() as u64));
    for program in programs {
        out.extend([0x58, 0x20]);
        out.extend(program);
    }
    if let Some(incident) = incident {
        out.push(5);
        out.extend(cbor_uint(0, incident));
    }
    out.extend(extra);
    out
}

/// The stored notices (R-149): every kind from 1 to 13, the program bound of eight and one over,
/// a number at the top of a 64-bit range, an incident number, and the shapes the reader refuses
/// (an unknown kind, a hash of 31 bytes, a key it does not know, a missing key, not a map).
fn notice_decode_seeds(out: &mut Vec<Seed>) {
    let time = 1_700_000_000;
    let hashes = |n: u8| -> Vec<[u8; 32]> { (1..=n).map(|b| [b; 32]).collect() };
    let mut seeds: Vec<(String, Vec<u8>)> = Vec::new();
    for kind in 1..=13 {
        seeds.push((
            format!("kind-{kind}"),
            notice_bytes(
                kind,
                time,
                kind * 1000,
                &hashes(1),
                (kind % 2 == 0).then_some(kind),
                &[],
            ),
        ));
    }
    let named = |name: &str, bytes: Vec<u8>| (name.to_owned(), bytes);
    seeds.extend([
        named("no-programs", notice_bytes(1, time, 0, &[], None, &[])),
        named(
            "eight-programs",
            notice_bytes(2, time, 3, &hashes(8), None, &[]),
        ),
        named(
            "nine-programs",
            notice_bytes(2, time, 3, &hashes(9), None, &[]),
        ),
        named(
            "largest-numbers",
            notice_bytes(3, u64::MAX, u64::MAX, &[], Some(u64::MAX), &[]),
        ),
        named("kind-zero", notice_bytes(0, time, 0, &[], None, &[])),
        named("kind-fourteen", notice_bytes(14, time, 0, &[], None, &[])),
        named("unknown-key", notice_bytes(1, time, 0, &[], None, &[6, 0])),
        // The count 0 written as a one-byte argument, 0x18 0x00, which is not the shortest form.
        named(
            "not-shortest-count",
            vec![0xa4, 1, 1, 2, 0, 3, 0x18, 0, 4, 0x80],
        ),
        named("short-hash", {
            let mut b = vec![0xa4, 1, 1, 2, 0, 3, 0, 4, 0x81, 0x58, 0x1f];
            b.extend([9; 31]);
            b
        }),
        named("missing-count", vec![0xa3, 1, 1, 2, 0, 4, 0x80]),
        named("not-a-map", vec![0x80]),
        named("empty", Vec::new()),
    ]);
    for (name, bytes) in seeds {
        out.push(Seed {
            target: SeedTarget::NoticeDecode,
            name: format!("notice-{name}"),
            bytes,
        });
    }
}

/// HMAC-SHA-256 written from RFC 2104 over `sha2`, so the signature seeds do not depend on the
/// code that signs and checks.
fn hmac_sha256_by_hand(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut inner_pad = [0x36_u8; 64];
    let mut outer_pad = [0x5c_u8; 64];
    for (i, byte) in key.iter().enumerate() {
        inner_pad[i] ^= byte;
        outer_pad[i] ^= byte;
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner.finalize());
    outer.finalize().into()
}

fn hex_text(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The `webhook_text` seeds of URLs at their bound and one over, and the forbidden addresses in their hidden forms.
fn webhook_url_seeds(add: &mut dyn FnMut(&str, u8, &[u8])) {
    // 0: the URL. The bound is 2,048 bytes.
    let exact = format!("https://example.org/{}", "a".repeat(2048 - 20));
    add("url-at-the-bound", 0, exact.as_bytes());
    add("url-one-over", 0, format!("{exact}a").as_bytes());
    for (name, url) in [
        ("url-plain", "https://example.org"),
        ("url-port-path-query", "https://example.org:8443/a?b=c"),
        ("url-ipv6", "https://[2001:db8::1]:6514/"),
        ("url-private", "https://10.1.2.3/"),
        ("url-loopback", "https://127.0.0.1/"),
        ("url-metadata", "https://169.254.169.254/"),
        ("url-mapped-metadata", "https://[::ffff:169.254.169.254]/"),
        ("url-nat64-metadata", "https://[64:ff9b::a9fe:a9fe]/"),
        ("url-6to4-metadata", "https://[2002:a9fe:a9fe::1]/"),
        ("url-short-loopback", "https://127.1/"),
        ("url-space", "https://example.org/a b"),
        ("url-user-information", "https://u:p@example.org/"),
        ("url-http", "http://example.org/"),
    ] {
        add(name, 0, url.as_bytes());
    }
    add("url-not-utf8", 0, &[0xff, 0xfe]);
}

/// The `webhook_text` seeds of status lines at 8,192 bytes and one over.
fn webhook_status_seeds(add: &mut dyn FnMut(&str, u8, &[u8])) {
    // 1: the status line. The line bound is 8,192 bytes.
    let line = |length: usize| {
        let mut bytes = b"HTTP/1.1 200 ".to_vec();
        bytes.resize(length, b'a');
        bytes.push(b'\n');
        bytes
    };
    add("status-at-the-bound", 1, &line(8192));
    add("status-one-over", 1, &line(8193));
    add("status-no-end", 1, &vec![b'a'; 16384]);
    add("status-204", 1, b"HTTP/1.1 204 No Content\r\nX: y\r\n\r\n");
    add("status-302-http-1-0", 1, b"HTTP/1.0 302 Found\n");
    add("status-099", 1, b"HTTP/1.1 099 x\n");
    add("status-http-2", 1, b"HTTP/2 200 OK\n");
}

/// The `webhook_text` seeds of signature headers that verify (HMAC by hand, the target's fixed key) and ones that nearly do.
fn webhook_header_seeds(add: &mut dyn FnMut(&str, u8, &[u8])) {
    // 2: the headers, `id`, `timestamp`, `signature` and the body, signed with the key [0x44; 32].
    let id = [0x22_u8; 16];
    let body = b"{\"v\":1}";
    let time = 1_700_000_000_u64;
    let signed = |id: &[u8; 16], time: u64, body: &[u8]| {
        let mut text = format!("{}.{time}.", hex_text(id)).into_bytes();
        text.extend_from_slice(body);
        format!("v1={}", hex_text(&hmac_sha256_by_hand(&[0x44; 32], &text)))
    };
    let wire = |id: &str, time: &str, signature: &str, body: &[u8]| {
        [
            format!("{id}\n{time}\n{signature}\n").into_bytes(),
            body.to_vec(),
        ]
        .concat()
    };
    add(
        "headers-verify",
        2,
        &wire(
            &hex_text(&id),
            &time.to_string(),
            &signed(&id, time, body),
            body,
        ),
    );
    add(
        "headers-body-changed",
        2,
        &wire(
            &hex_text(&id),
            &time.to_string(),
            &signed(&id, time, body),
            b"{\"v\":2}",
        ),
    );
    add(
        "headers-other-id",
        2,
        &wire(
            &hex_text(&[0x23; 16]),
            &time.to_string(),
            &signed(&id, time, body),
            body,
        ),
    );
    add(
        "headers-other-time",
        2,
        &wire(
            &hex_text(&id),
            &(time + 1).to_string(),
            &signed(&id, time, body),
            body,
        ),
    );
    add(
        "headers-negative-time",
        2,
        &wire(&hex_text(&id), "-1", &signed(&id, time, body), body),
    );
    add(
        "headers-time-over-64-bits",
        2,
        &wire(
            &hex_text(&id),
            "18446744073709551616",
            &signed(&id, time, body),
            body,
        ),
    );
    add(
        "headers-upper-case-signature",
        2,
        &wire(
            &hex_text(&id),
            &time.to_string(),
            &signed(&id, time, body).to_uppercase(),
            body,
        ),
    );
    add(
        "headers-other-scheme",
        2,
        &wire(
            &hex_text(&id),
            &time.to_string(),
            &signed(&id, time, body).replace("v1=", "v2="),
            body,
        ),
    );
    add("headers-empty-body-and-lines", 2, b"\n\n\n");
}

/// The `webhook_text` seeds of lists of destinations.
fn webhook_list_seeds(add: &mut dyn FnMut(&str, u8, &[u8])) {
    // 3: the list of destinations, one line each, a trailing newline, at most eight.
    let dest = |n: u8, format: &str, url: &str| format!("{:032x} {format} {url}\n", u128::from(n));
    add("list-empty", 3, b"");
    add(
        "list-one",
        3,
        dest(1, "generic", "https://siem.example.org/in").as_bytes(),
    );
    let eight: String = (1..=8)
        .map(|n| dest(n, "slack", "https://hooks.example.org/in"))
        .collect();
    add("list-eight", 3, eight.as_bytes());
    let nine = format!("{eight}{}", dest(9, "siem", "https://siem.example.org/in"));
    add("list-nine", 3, nine.as_bytes());
    add(
        "list-no-final-newline",
        3,
        dest(1, "generic", "https://siem.example.org/in")
            .trim_end()
            .as_bytes(),
    );
    add(
        "list-zero-id",
        3,
        dest(0, "generic", "https://siem.example.org/in").as_bytes(),
    );
    add(
        "list-http",
        3,
        dest(1, "generic", "http://siem.example.org/in").as_bytes(),
    );
    add(
        "list-unknown-format",
        3,
        dest(1, "mail", "https://siem.example.org/in").as_bytes(),
    );
    add(
        "list-repeated-id",
        3,
        format!("{0}{0}", dest(1, "slack", "https://a.example.org/in")).as_bytes(),
    );
}

/// The `webhook_text` seeds of messages to the notifier.
fn webhook_to_notifier_seeds(add: &mut dyn FnMut(&str, u8, &[u8])) {
    // 4: a message to the notifier: a status question, a notice for one user and for one
    // destination, and the destinations of a user with one destination and its two keys.
    add("to-status", 4, &[3]);
    let notice = notice_bytes(1, 1_700_000_000, 2, &[[7; 32]], None, &[]);
    let notice_message = |only: Option<[u8; 16]>, body: &[u8]| {
        let mut m = vec![2, 0, 0, 0x03, 0xe8];
        match only {
            Some(id) => {
                m.push(1);
                m.extend(id);
            }
            None => m.push(0),
        }
        m.extend(u16::try_from(body.len()).expect("short").to_be_bytes());
        m.extend(body);
        m
    };
    add("to-notice-all", 4, &notice_message(None, &notice));
    add("to-notice-one", 4, &notice_message(Some([5; 16]), &notice));
    add("to-notice-bad-flag", 4, &{
        let mut m = notice_message(None, &notice);
        m[5] = 2;
        m
    });
    add("to-notice-cut", 4, &notice_message(None, &notice)[..12]);
    add(
        "to-notice-trailing-byte",
        4,
        &[notice_message(None, &notice), vec![0]].concat(),
    );
    let destinations = |count: u8, key: u8, id: u8| {
        let mut m = vec![1, 0, 0, 0x03, 0xe8];
        m.extend([6_u8; 16]);
        m.push(count);
        for n in 0..count {
            m.extend([id.wrapping_add(n); 16]);
            m.push(1);
            let url = b"https://siem.example.org/in";
            m.extend(u16::try_from(url.len()).expect("short").to_be_bytes());
            m.extend(url);
            m.extend([key; 64]);
        }
        m
    };
    add("to-destinations-one", 4, &destinations(1, 9, 5));
    add("to-destinations-none", 4, &destinations(0, 9, 5));
    add("to-destinations-eight", 4, &destinations(8, 9, 5));
    add("to-destinations-nine", 4, &destinations(9, 9, 5));
    add("to-destinations-zero-key", 4, &destinations(1, 0, 5));
    add("to-destinations-zero-id", 4, &destinations(1, 9, 0));
    add("to-unknown-tag", 4, &[9]);
}

/// The `webhook_text` seeds of answers of the notifier.
fn webhook_from_notifier_seeds(add: &mut dyn FnMut(&str, u8, &[u8])) {
    // 5: an answer of the notifier.
    add("from-done", 5, &[1, 2]);
    add("from-refused", 5, &[3]);
    add("from-refused-trailing", 5, &[3, 0]);
    let status = |users: u8, destinations: u8| {
        let mut m = vec![2, users];
        for u in 0..users {
            m.extend((1000 + u32::from(u)).to_be_bytes());
            m.push(destinations);
            for d in 0..destinations {
                m.extend([d + 1; 16]);
                for n in 1..=6_u64 {
                    m.extend(n.to_be_bytes());
                }
            }
        }
        m
    };
    add("from-status-none", 5, &status(0, 0));
    add("from-status-one", 5, &status(1, 1));
    add("from-status-47-users", 5, &status(47, 8));
    add("from-status-48-users", 5, &status(48, 1));
    add("from-status-nine-destinations", 5, &status(1, 9));
    add("from-unknown-tag", 5, &[0]);
}

/// The inputs of `webhook_text`, one reader at a time (selector byte, then its text): URLs,
/// status lines, signature headers, lists of destinations and the two messages of the notifier
/// link, each at its limits and one over.
fn webhook_text_seeds(out: &mut Vec<Seed>) {
    let mut seeds: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |name: &str, selector: u8, body: &[u8]| {
        seeds.push((name.to_owned(), [&[selector][..], body].concat()));
    };
    webhook_url_seeds(&mut add);
    webhook_status_seeds(&mut add);
    webhook_header_seeds(&mut add);
    webhook_list_seeds(&mut add);
    webhook_to_notifier_seeds(&mut add);
    webhook_from_notifier_seeds(&mut add);
    for (name, bytes) in seeds {
        out.push(Seed {
            target: SeedTarget::WebhookText,
            name: format!("webhook-{name}"),
            bytes,
        });
    }
}

/// The texts of `guard.toml`, and the file at its size limit of 4,096 bytes and one byte over.
fn guard_toml_seeds(out: &mut Vec<Seed>) {
    for (name, text) in GUARD_TOMLS {
        out.push(Seed {
            target: SeedTarget::GuardToml,
            name: format!("guard-{name}"),
            bytes: text.as_bytes().to_vec(),
        });
    }
    // A comment pads the one-key file to the length.
    let padded = |len: usize| {
        let head = "[playbook]\nfreeze_score = 260\n#";
        let mut text = head.to_owned();
        text.push_str(&"x".repeat(len - head.len()));
        text.into_bytes()
    };
    for (name, len) in [("size-at-the-limit", 4096), ("size-over-the-limit", 4097)] {
        out.push(Seed {
            target: SeedTarget::GuardToml,
            name: format!("guard-{name}"),
            bytes: padded(len),
        });
    }
}

/// Every vector input that a fuzz target can start from, plus a few configs, ID texts and
/// signed messages.
#[must_use]
pub fn seeds() -> Vec<Seed> {
    let mut out = Vec::new();
    for set in sets() {
        // "tv-03-cbor.json" becomes "tv-03".
        let prefix = set.file.get(..5).unwrap_or(set.file);
        for (index, (_, test)) in set.tests().enumerate() {
            for (key, input) in &test.inputs {
                let (target, bytes) = match (*key, input) {
                    ("file", Input::Bytes(bytes)) => (SeedTarget::Preamble, bytes.clone()),
                    ("cbor", Input::Bytes(bytes)) => {
                        // A pack header's CBOR also seeds the pack header target.
                        if set.set == "TV-11"
                            && let Some(input) = pack_header_seed(test, bytes)
                        {
                            out.push(Seed {
                                target: SeedTarget::PackHeader,
                                name: format!("{prefix}-{:04}-header", index + 1),
                                bytes: input,
                            });
                        }
                        // The structures and nodes of TV-10 also seed their own targets.
                        if set.set == "TV-10" || set.set == "TV-21" || set.set == "TV-22" {
                            out.extend(table_seeds(prefix, index, test, bytes));
                        }
                        // The CBOR targets take at most 4,096 bytes; an 8 KiB header is for
                        // `pack_header` alone.
                        if bytes.len() > 4096 {
                            continue;
                        }
                        (SeedTarget::Cbor, bytes.clone())
                    }
                    ("header", Input::Bytes(bytes)) if set.set == "TV-12" => {
                        (SeedTarget::Shard, bytes.clone())
                    }
                    ("body", Input::Bytes(bytes)) if set.set == "TV-13" && bytes.len() <= 4096 => {
                        (SeedTarget::Manifest, bytes.clone())
                    }
                    ("path" | "pathPattern", Input::Bytes(_)) if set.set == "TV-21" => {
                        match path_seed(test) {
                            Some(bytes) => (SeedTarget::Path, bytes),
                            None => continue,
                        }
                    }
                    ("path", Input::Text(path)) => (SeedTarget::StoreKey, path.as_bytes().to_vec()),
                    // TV-20's store names, the `log/` segment names among them.
                    ("name", Input::Text(name)) if set.set == "TV-20" => {
                        (SeedTarget::StoreKey, name.as_bytes().to_vec())
                    }
                    ("sealed", Input::Bytes(bytes)) => (SeedTarget::Sealed, bytes.clone()),
                    ("inner", Input::Bytes(bytes)) => (SeedTarget::Inner, bytes.clone()),
                    ("chunk", Input::Bytes(bytes)) => (SeedTarget::Chunk, bytes.clone()),
                    (name, Input::Bytes(bytes))
                        if set.set == "TV-19" && name.starts_with("segment") =>
                    {
                        (SeedTarget::LogSegment, [&[0u8][..], bytes].concat())
                    }
                    ("frame", Input::Bytes(bytes)) => match int_input(test, "plainLen") {
                        Some(plain_len) => (SeedTarget::Frame, framed(plain_len, bytes)),
                        None => continue,
                    },
                    ("frameHead", Input::Bytes(_)) => match zero_run_frame(test) {
                        Some(bytes) => (SeedTarget::Frame, bytes),
                        None => continue,
                    },
                    ("chunkerSeed", Input::Bytes(_)) => match chunker_seed(test) {
                        Some(bytes) => (SeedTarget::Chunker, bytes),
                        None => continue,
                    },
                    _ => continue,
                };
                // The input name keeps two inputs of one test apart.
                let name = format!("{prefix}-{:04}-{key}", index + 1);
                out.push(Seed {
                    target,
                    name,
                    bytes,
                });
            }
        }
    }
    out.extend(key_file_seeds());
    out.extend(fixed_seeds());
    out.extend(crate::root_seeds::seeds());
    out.extend(crate::tv23::seeds());
    out.extend(crate::tv24::seeds());
    out.extend(vault_read_seeds());
    out
}

/// The seeds of the key-file targets from TV-06, TV-08, TV-14, TV-16 and TV-26: each test's own inputs
/// laid out as the target reads them, so the fuzzer starts from files that open and from each
/// rule broken once.
#[allow(clippy::too_many_lines, reason = "one table of layouts")]
fn key_file_seeds() -> Vec<Seed> {
    // (set, group, target, mode byte, the inputs that come before the file, in order).
    type Layout = (
        &'static str,
        &'static str,
        SeedTarget,
        Option<u8>,
        &'static [&'static str],
    );
    const LAYOUTS: [Layout; 14] = [
        (
            "TV-06",
            "KeyringFile",
            SeedTarget::KeyFile,
            Some(0),
            &["rootKey", "vaultId", "file"],
        ),
        (
            "TV-06",
            "EpochFile",
            SeedTarget::KeyFile,
            Some(1),
            &["keyringKey", "vaultId", "file"],
        ),
        (
            "TV-06",
            "VaultSignFile",
            SeedTarget::KeyFile,
            Some(2),
            &["rootKey", "vaultId", "file"],
        ),
        (
            "TV-06",
            "DeviceKeyFile",
            SeedTarget::KeyFile,
            Some(3),
            &["rootKey", "vaultId", "file"],
        ),
        (
            "TV-06",
            "LogKeyFile",
            SeedTarget::KeyFile,
            Some(4),
            &["rootKey", "vaultId", "file"],
        ),
        ("TV-08", "SlotParse", SeedTarget::SlotParse, None, &["file"]),
        ("TV-26", "TpmSlot", SeedTarget::SlotParse, None, &["file"]),
        (
            "TV-26",
            "TpmProtector",
            SeedTarget::KeyFile,
            Some(3),
            &["rootKey", "vaultId", "file"],
        ),
        (
            "TV-15",
            "StateFile",
            SeedTarget::DeviceState,
            Some(0),
            &["file"],
        ),
        // The states with a `last_log` head (key -4).
        (
            "TV-15",
            "LastLog",
            SeedTarget::DeviceState,
            Some(0),
            &["file"],
        ),
        ("TV-18", "JobOpen", SeedTarget::QueueJob, Some(0), &["file"]),
        (
            "TV-14",
            "ConfigOpen",
            SeedTarget::TrustFile,
            Some(0),
            &["vaultId", "file"],
        ),
        (
            "TV-14",
            "CertificateOpen",
            SeedTarget::TrustFile,
            Some(1),
            &["masterPk", "vaultId", "file"],
        ),
        (
            "TV-14",
            "DeviceSetOpen",
            SeedTarget::TrustFile,
            Some(2),
            &["masterPk", "vaultId", "file"],
        ),
    ];
    let mut out = Vec::new();
    for set in sets() {
        for (group, tests) in &set.groups {
            for (index, test) in tests.iter().enumerate() {
                let name = format!("{}-{group}-{:04}", set.set.to_ascii_lowercase(), index + 1);
                if let Some((_, _, target, mode, keys)) =
                    LAYOUTS.iter().find(|(layout_set, layout_group, ..)| {
                        *layout_set == set.set && layout_group == group
                    })
                {
                    let mut bytes: Vec<u8> = mode.iter().copied().collect();
                    for key in *keys {
                        bytes.extend_from_slice(bytes_input(test, key).unwrap_or_default());
                    }
                    out.push(Seed {
                        target: *target,
                        name,
                        bytes,
                    });
                } else if set.set == "TV-16" && *group == "VaultIdText" {
                    if let Some(Input::Text(text)) = test
                        .inputs
                        .iter()
                        .find_map(|(key, input)| (*key == "text").then_some(input))
                    {
                        out.push(Seed {
                            target: SeedTarget::IdText,
                            name,
                            bytes: text.as_bytes().to_vec(),
                        });
                    }
                } else if set.set == "TV-16" && *group == "RecoveryText" {
                    let mut bytes = bytes_input(test, "vaultId").unwrap_or_default().to_vec();
                    if let Some(Input::Text(text)) = test
                        .inputs
                        .iter()
                        .find_map(|(key, input)| (*key == "text").then_some(input))
                    {
                        bytes.extend_from_slice(text.as_bytes());
                    }
                    out.push(Seed {
                        target: SeedTarget::RecoveryText,
                        name,
                        bytes,
                    });
                }
            }
        }
    }
    for (name, map) in crate::tv18::covered_maps() {
        out.push(Seed {
            target: SeedTarget::QueueJob,
            name: format!("tv-18-covered-map-{name}"),
            bytes: [&[1u8][..], &map].concat(),
        });
    }
    for (name, mode, data) in crate::tv19::fuzz_inputs() {
        out.push(Seed {
            target: SeedTarget::LogSegment,
            name: format!("tv-19-fuzz-{name}"),
            bytes: [&[mode][..], &data].concat(),
        });
    }
    for (name, map) in crate::tv15::state_maps() {
        out.push(Seed {
            target: SeedTarget::DeviceState,
            name: format!("tv-15-state-map-{name}"),
            bytes: [&[1u8][..], &map].concat(),
        });
    }
    out
}

/// Edit scripts for the `vault_read` target: none, one edit of each kind on a few shards, and
/// every shard flipped in the middle (so each kind of stored file is reached).
fn vault_read_seeds() -> Vec<Seed> {
    let mut scripts: Vec<(String, Vec<u8>)> = vec![("untouched".to_owned(), Vec::new())];
    for (kind, name) in [(0u8, "flip"), (2, "cut"), (3, "emptied")] {
        for pick in [0u8, 1, 2] {
            scripts.push((
                format!("{name}-shard-{pick}"),
                vec![(kind << 6) | pick, 0, 40, 1],
            ));
        }
    }
    scripts.push(("delete-shard-0".to_owned(), vec![0xc0, 0, 0, 0]));
    scripts.push(("two-edits".to_owned(), vec![0, 0, 9, 3, 1, 1, 200, 7]));
    scripts.push(("flip-at-start".to_owned(), vec![0, 0, 0, 255]));
    // A shard emptied and then flipped: the flip has no byte to change.
    scripts.push((
        "emptied-then-flipped".to_owned(),
        vec![0xc0, 0, 0, 1, 0x00, 0, 0, 1],
    ));
    // The same scripts edit the vault of `vault_read` and the one whose root names candidates.
    scripts
        .into_iter()
        .flat_map(|(name, bytes)| {
            [
                Seed {
                    target: SeedTarget::VaultRead,
                    name: format!("vault-read-{name}"),
                    bytes: bytes.clone(),
                },
                Seed {
                    target: SeedTarget::CandidateRead,
                    name: format!("candidate-read-{name}"),
                    bytes,
                },
            ]
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framed_lengths_are_24_bit_big_endian() {
        assert_eq!(framed(0x01_02_03, &[9]), [1, 2, 3, 9]);
        assert_eq!(framed((1 << 24) - 1, &[]), [0xff; 3]);
    }

    #[test]
    #[should_panic(expected = "fits in 24 bits")]
    fn framed_rejects_a_length_of_2_pow_24() {
        let _ = framed(1 << 24, &[]);
    }
}

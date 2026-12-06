//! The list of fuzz targets.

use crate::{
    admin_details, api_message, candidate_read, cli_args, fuse_request, guard_answer, guard_text,
    guard_toml, helper_request, logind_message, policy_path, policy_toml, proc_text, verity_text,
};
use crate::{cbor_differential, cbor_document, cbor_structured, config_toml, cx_open, id_text};
use crate::{chunker, data_blob_open, decompress, inner_plaintext, key_file_open};
use crate::{device_state, job_open, log_segment, recovery_decode, slot_parse, trust_open};
use crate::{
    index_entry, index_path, index_read, manifest_open, pack_header, preamble, root_open,
    shard_open, store_key, table_load, table_structure, tree_node, tree_read, vault_read,
    verifying_key,
};
use crate::{
    inspector_request, notice_decode, notifier_link, snapshot_lock, snapshot_open, webhook_text,
};

/// A fuzz target body: panics when a property fails on the input.
pub type Target = fn(&[u8]);

/// Every target, by the name its fuzz binary and regression directory use.
pub const TARGETS: [(&str, Target); 52] = [
    ("preamble", preamble),
    ("cbor_document", cbor_document),
    ("cbor_differential", cbor_differential),
    ("cbor_structured", cbor_structured),
    ("store_key", store_key),
    ("config_toml", config_toml),
    ("id_text", id_text),
    ("cli_args", cli_args),
    ("cx_open", cx_open),
    ("verifying_key", verifying_key),
    ("inner_plaintext", inner_plaintext),
    ("decompress", decompress),
    ("data_blob_open", data_blob_open),
    ("chunker", chunker),
    ("pack_header", pack_header),
    ("shard_open", shard_open),
    ("manifest_open", manifest_open),
    ("index_path", index_path),
    ("index_entry", index_entry),
    ("index_read", index_read),
    ("table_structure", table_structure),
    ("tree_node", tree_node),
    ("tree_read", tree_read),
    ("table_load", table_load),
    ("root_open", root_open),
    ("vault_read", vault_read),
    ("candidate_read", candidate_read),
    ("key_file_open", key_file_open),
    ("slot_parse", slot_parse),
    ("recovery_decode", recovery_decode),
    ("trust_open", trust_open),
    ("device_state", device_state),
    ("job_open", job_open),
    ("log_segment", log_segment),
    ("snapshot_open", snapshot_open),
    ("snapshot_lock", snapshot_lock),
    ("api_message", api_message),
    ("policy_toml", policy_toml),
    ("policy_path", policy_path),
    ("proc_text", proc_text),
    ("fuse_request", fuse_request),
    ("helper_request", helper_request),
    ("logind_message", logind_message),
    ("admin_details", admin_details),
    ("guard_toml", guard_toml),
    ("verity_text", verity_text),
    ("guard_text", guard_text),
    ("guard_answer", guard_answer),
    ("notice_decode", notice_decode),
    ("notifier_link", notifier_link),
    ("webhook_text", webhook_text),
    ("inspector_request", inspector_request),
];

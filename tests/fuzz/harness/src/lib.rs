//! Fuzz target bodies for the `crypthix-types` parsers and the `crypthix-crypto` and
//! `crypthix-core` entry points that read stored bytes (M-29, T-39), and the independent
//! minicbor oracle the CBOR differential target compares against.
//!
//! Each target is a plain function of the input bytes that panics when a property fails. The
//! cargo-fuzz binaries in `tests/fuzz/fuzz_targets` only call these, and `tests/replay.rs` runs
//! them on every vector input and saved regression on stable Rust.

mod admin_details;
mod api_message;
mod candidate_read;
mod cbor_differential;
mod cbor_document;
mod cbor_model;
mod cbor_structured;
mod chunker;
mod cli_args;
mod config_toml;
mod cx_open;
mod data_blob_open;
mod decompress;
mod device_state;
mod fuse_request;
mod helper_request;
mod id_text;
mod index_entry;
mod index_path;
mod index_read;
mod inner_plaintext;
mod job_open;
mod key_file_open;
mod log_segment;
mod manifest_open;
mod oracle;
mod pack_header;
mod policy_path;
mod policy_toml;
mod preamble;
mod proc_text;
mod recovery_decode;
mod root_open;
mod shard_open;
mod slot_parse;
mod store_key;
mod table_load;
mod table_shared;
mod table_structure;
mod targets;
mod tree_node;
mod tree_read;
mod trust_open;
mod vault_read;
mod verifying_key;

pub use admin_details::admin_details;
pub use api_message::{api_message, check as api_message_check};
pub use candidate_read::candidate_read;
pub use cbor_differential::{SMALL, cbor_differential};
pub use cbor_document::cbor_document;
pub use cbor_model::CborModel;
pub use cbor_structured::cbor_structured;
pub use chunker::chunker;
pub use cli_args::cli_args;
pub use config_toml::config_toml;
pub use cx_open::cx_open;
pub use data_blob_open::data_blob_open;
pub use decompress::decompress;
pub use device_state::device_state;
pub use fuse_request::fuse_request;
pub use helper_request::helper_request;
pub use id_text::id_text;
pub use index_entry::index_entry;
pub use index_path::index_path;
pub use index_read::index_read;
pub use inner_plaintext::inner_plaintext;
pub use job_open::{job_open, job_open_accepts};
pub use key_file_open::key_file_open;
pub use log_segment::{log_segment, log_segment_accepts};
pub use manifest_open::{manifest_open, manifest_open_accepts};
pub use oracle::{OracleLimits, accepts};
pub use pack_header::{pack_header, pack_header_accepts};
pub use policy_path::policy_path;
pub use policy_toml::policy_toml;
pub use preamble::preamble;
pub use proc_text::proc_text;
pub use recovery_decode::recovery_decode;
pub use root_open::{root_open, root_open_accepts};
pub use shard_open::{shard_open, shard_open_accepts};
pub use slot_parse::slot_parse;
pub use store_key::store_key;
pub use table_load::table_load;
pub use table_structure::table_structure;
pub use targets::{TARGETS, Target};
pub use tree_node::tree_node;
pub use tree_read::tree_read;
pub use trust_open::trust_open;
pub use vault_read::vault_read;
pub use verifying_key::verifying_key;

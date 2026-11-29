//! Fuzz target `tree_node`: see `crypthix_fuzz_harness::tree_node`.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| crypthix_fuzz_harness::tree_node(data));

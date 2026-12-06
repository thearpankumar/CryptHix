//! Process hardening: no core dumps and no ptrace attach (M-13, R-26, R-28). The code lives in
//! `crypthix-hardening`, which the daemon uses too.

pub use crypthix_hardening::process::{DumpState, bpf_lsm_active, dump_state, harden};

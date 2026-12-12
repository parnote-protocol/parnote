// SPDX-License-Identifier: MIT OR Apache-2.0
//! libFuzzer entry point: `cargo +nightly fuzz run secp_differential` (Phase 5 PEX).
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    parnote_fuzz_pex::pex_secp::run(data);
});

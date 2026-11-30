// SPDX-License-Identifier: MIT OR Apache-2.0
//! The mainnet verifying-key slot (Phase 5).
//!
//! The mainnet key comes from the public Phase 5 multi-party ceremony
//! (`PROTOCOL_POOL.md` Section 7.3). Until it is committed here, a build
//! without the `devnet-test-vk` feature fails with the `compile_error!` below.
//!
//! The `parnote_vk_blocklist_selftest` cfg exists only for
//! `scripts/check_vk_blocklist.sh`: each value places a known-bad key in this
//! slot, and the script asserts that the compile-time guards reject the build.
//! Under that cfg a build can therefore never succeed.

use super::VerifyingKey;

#[cfg(not(any(
    parnote_vk_blocklist_selftest = "exact",
    parnote_vk_blocklist_selftest = "delta",
    parnote_vk_blocklist_selftest = "generator"
)))]
compile_error!(
    "parnote-pool: no mainnet Groth16 verifying key is provisioned yet (Phase 5 MPC ceremony). \
     Build with `--features devnet-test-vk` for Devnet, LiteSVM and tests; that key must never reach mainnet."
);

/// Placeholder that only exists so the `compile_error!` above is the sole diagnostic.
#[cfg(not(any(
    parnote_vk_blocklist_selftest = "exact",
    parnote_vk_blocklist_selftest = "delta",
    parnote_vk_blocklist_selftest = "generator"
)))]
pub const MAINNET_VK: VerifyingKey =
    VerifyingKey { alpha_g1: [0; 64], beta_g2: [0; 128], gamma_g2: [0; 128], delta_g2: [0; 128], ic: [[0; 64]; 8] };

/// Self-test: the exact `DEVNET_TEST_ONLY` key (delta and digest both match).
#[cfg(parnote_vk_blocklist_selftest = "exact")]
pub const MAINNET_VK: VerifyingKey = super::devnet_test_only::DEVNET_TEST_ONLY_VK;

/// Self-test: the devnet key with one `IC` byte changed (digest differs, `vk_delta_2` matches).
#[cfg(parnote_vk_blocklist_selftest = "delta")]
pub const MAINNET_VK: VerifyingKey = {
    let mut vk = super::devnet_test_only::DEVNET_TEST_ONLY_VK;
    vk.ic[0][63] ^= 1;
    vk
};

/// Self-test: an uncontributed phase-2 key (`delta` equal to the G2 generator).
#[cfg(parnote_vk_blocklist_selftest = "generator")]
pub const MAINNET_VK: VerifyingKey = {
    let mut vk = super::devnet_test_only::DEVNET_TEST_ONLY_VK;
    vk.delta_g2 = super::guard::G2_GENERATOR;
    vk
};

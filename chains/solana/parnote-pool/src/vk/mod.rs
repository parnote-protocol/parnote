// SPDX-License-Identifier: MIT OR Apache-2.0
//! The embedded Groth16 verifying key and its compile-time guards.
//!
//! | Build | Embedded key | Compile-time checks |
//! | :--- | :--- | :--- |
//! | `--features devnet-test-vk` | `DEVNET_TEST_ONLY` (`devnet_test_only.rs`) | structural soundness |
//! | default (mainnet) | Phase 5 MPC key (`mainnet.rs`) | structural soundness **and** the `DEVNET_TEST_ONLY` blocklist |
//!
//! Until the Phase 5 ceremony key is committed, a default build stops with a
//! `compile_error!`: a mainnet binary cannot be produced at all, and in
//! particular cannot embed the devnet key. Once a key is placed in
//! `mainnet.rs`, the blocklist (the `const` assertions at the end of this file) rejects it
//! at compile time if its `vk_delta_2` or its canonical digest equals the
//! `DEVNET_TEST_ONLY` key's (`PICUS_VERIFICATION_REPORT.md` Section 7 item 11).

#![forbid(unsafe_code)]

pub mod blocklist;
mod guard;

#[cfg(any(
    feature = "devnet-test-vk",
    parnote_vk_blocklist_selftest = "exact",
    parnote_vk_blocklist_selftest = "delta",
    parnote_vk_blocklist_selftest = "generator"
))]
mod devnet_test_only;

#[cfg(not(feature = "devnet-test-vk"))]
mod mainnet;

pub use guard::{
    G2_GENERATOR, canonical_digest, delta_is_g2_generator, delta_is_gamma, has_devnet_test_only_delta,
    has_devnet_test_only_digest, no_point_at_infinity,
};

/// Number of public inputs (`PROTOCOL_POOL.md` Section 7.1).
pub const NUM_PUBLIC_INPUTS: usize = 7;

/// A Groth16 verifying key in the alt_bn128 syscall encoding: G1 is
/// `x || y` and G2 is `x_c1 || x_c0 || y_c1 || y_c0`, all big-endian (EIP-197).
///
/// `repr(C)` with only byte-array fields: the embedded key occupies exactly
/// its 960-byte [`VerifyingKey::canonical_bytes`] in the program image, which
/// the deploy-tooling scan (`scripts/check_elf_no_devnet_vk.py`) relies on.
#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyingKey {
    /// `alpha` (G1).
    pub alpha_g1: [u8; 64],
    /// `beta` (G2).
    pub beta_g2: [u8; 128],
    /// `gamma` (G2).
    pub gamma_g2: [u8; 128],
    /// `delta` (G2).
    pub delta_g2: [u8; 128],
    /// `IC[0..8]` (G1): `vk_x = IC[0] + sum_i input_i * IC[i + 1]`.
    pub ic: [[u8; 64]; NUM_PUBLIC_INPUTS + 1],
}

impl VerifyingKey {
    /// Length of [`VerifyingKey::canonical_bytes`].
    pub const CANONICAL_LEN: usize = 64 + 3 * 128 + (NUM_PUBLIC_INPUTS + 1) * 64;

    /// `alpha_g1 || beta_g2 || gamma_g2 || delta_g2 || ic[0] || ... || ic[7]` (960 bytes).
    pub const fn canonical_bytes(&self) -> [u8; Self::CANONICAL_LEN] {
        let mut out = [0u8; Self::CANONICAL_LEN];
        let mut o = 0;
        o = put(&mut out, o, &self.alpha_g1);
        o = put(&mut out, o, &self.beta_g2);
        o = put(&mut out, o, &self.gamma_g2);
        o = put(&mut out, o, &self.delta_g2);
        let mut i = 0;
        while i < self.ic.len() {
            o = put(&mut out, o, &self.ic[i]);
            i += 1;
        }
        assert!(o == Self::CANONICAL_LEN);
        out
    }
}

const fn put(out: &mut [u8], at: usize, src: &[u8]) -> usize {
    let mut i = 0;
    while i < src.len() {
        out[at + i] = src[i];
        i += 1;
    }
    at + src.len()
}

/// The verifying key selected for this build, as a `const` (compile-time checks).
#[cfg(feature = "devnet-test-vk")]
pub const EMBEDDED_VK_CONST: VerifyingKey = devnet_test_only::DEVNET_TEST_ONLY_VK;
/// The verifying key selected for this build, as a `const` (compile-time checks).
#[cfg(not(feature = "devnet-test-vk"))]
pub const EMBEDDED_VK_CONST: VerifyingKey = mainnet::MAINNET_VK;

const _: () = assert!(core::mem::size_of::<VerifyingKey>() == VerifyingKey::CANONICAL_LEN);
const _: () = assert!(core::mem::align_of::<VerifyingKey>() == 1);

/// The verifying key embedded in this build (read-only data, never copied to the stack).
pub static EMBEDDED_VK: VerifyingKey = EMBEDDED_VK_CONST;

/// `true` iff this build embeds the `DEVNET_TEST_ONLY` key.
pub const EMBEDS_DEVNET_TEST_ONLY_KEY: bool = cfg!(feature = "devnet-test-vk");

// Each check is a separate `const` item, so `rustc` evaluates and reports
// every failing check independently.

// Every build: the embedded key must be structurally sound.
const _: () =
    assert!(guard::no_point_at_infinity(&EMBEDDED_VK_CONST), "verifying key: a point is the point at infinity");
const _: () =
    assert!(!guard::delta_is_gamma(&EMBEDDED_VK_CONST), "verifying key: delta == gamma (degenerate phase-2 key)");
const _: () = assert!(
    !guard::delta_is_g2_generator(&EMBEDDED_VK_CONST),
    "verifying key: delta is the G2 generator (uncontributed phase-2 key)"
);

// Mainnet builds (no `devnet-test-vk`): the DEVNET_TEST_ONLY blocklist,
// by `vk_delta_2` and by canonical digest
// (`PICUS_VERIFICATION_REPORT.md` Section 7 item 11).
#[cfg(not(feature = "devnet-test-vk"))]
const _: () = assert!(
    !has_devnet_test_only_delta(&EMBEDDED_VK_CONST),
    "BLOCKLIST: the embedded verifying key has the DEVNET_TEST_ONLY vk_delta_2; it must never be built without the `devnet-test-vk` feature"
);
#[cfg(not(feature = "devnet-test-vk"))]
const _: () = assert!(
    !has_devnet_test_only_digest(&EMBEDDED_VK_CONST),
    "BLOCKLIST: the embedded verifying key is the DEVNET_TEST_ONLY key (canonical digest match); it must never be built without the `devnet-test-vk` feature"
);

// Devnet builds: the embedded key must be exactly the blocklisted key, so the
// blocklist entries can never silently drift from the key they describe.
#[cfg(feature = "devnet-test-vk")]
const _: () = assert!(
    has_devnet_test_only_delta(&EMBEDDED_VK_CONST),
    "devnet-test-vk: blocklist vk_delta_2 drifted from the embedded key"
);
#[cfg(feature = "devnet-test-vk")]
const _: () = assert!(
    has_devnet_test_only_digest(&EMBEDDED_VK_CONST),
    "devnet-test-vk: blocklist digest drifted from the embedded key"
);

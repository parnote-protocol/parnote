// SPDX-License-Identifier: MIT OR Apache-2.0
//! Compile-time verifying-key checks (`const fn`, evaluated by `rustc`).

use super::{
    VerifyingKey,
    blocklist::{DEVNET_TEST_ONLY_DELTA_G2, DEVNET_TEST_ONLY_VK_DIGEST},
};

/// The BN254 G2 generator in the alt_bn128 encoding. snarkjs always sets
/// `gamma` to it, and an uncontributed phase-2 key also has `delta` equal to it.
pub const G2_GENERATOR: [u8; 128] = [
    0x19, 0x8e, 0x93, 0x93, 0x92, 0x0d, 0x48, 0x3a, 0x72, 0x60, 0xbf, 0xb7, 0x31, 0xfb, 0x5d, 0x25, 0xf1, 0xaa, 0x49,
    0x33, 0x35, 0xa9, 0xe7, 0x12, 0x97, 0xe4, 0x85, 0xb7, 0xae, 0xf3, 0x12, 0xc2, 0x18, 0x00, 0xde, 0xef, 0x12, 0x1f,
    0x1e, 0x76, 0x42, 0x6a, 0x00, 0x66, 0x5e, 0x5c, 0x44, 0x79, 0x67, 0x43, 0x22, 0xd4, 0xf7, 0x5e, 0xda, 0xdd, 0x46,
    0xde, 0xbd, 0x5c, 0xd9, 0x92, 0xf6, 0xed, 0x09, 0x06, 0x89, 0xd0, 0x58, 0x5f, 0xf0, 0x75, 0xec, 0x9e, 0x99, 0xad,
    0x69, 0x0c, 0x33, 0x95, 0xbc, 0x4b, 0x31, 0x33, 0x70, 0xb3, 0x8e, 0xf3, 0x55, 0xac, 0xda, 0xdc, 0xd1, 0x22, 0x97,
    0x5b, 0x12, 0xc8, 0x5e, 0xa5, 0xdb, 0x8c, 0x6d, 0xeb, 0x4a, 0xab, 0x71, 0x80, 0x8d, 0xcb, 0x40, 0x8f, 0xe3, 0xd1,
    0xe7, 0x69, 0x0c, 0x43, 0xd3, 0x7b, 0x4c, 0xe6, 0xcc, 0x01, 0x66, 0xfa, 0x7d, 0xaa,
];

/// SHA-256 of [`VerifyingKey::canonical_bytes`], computed at compile time.
pub const fn canonical_digest(vk: &VerifyingKey) -> [u8; 32] {
    sha2_const_stable::Sha256::new().update(&vk.canonical_bytes()).finalize()
}

const fn eq<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut i = 0;
    while i < N {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn all_zero(a: &[u8]) -> bool {
    let mut i = 0;
    while i < a.len() {
        if a[i] != 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// `true` iff no point of the key is the point at infinity (the all-zero
/// alt_bn128 encoding).
pub const fn no_point_at_infinity(vk: &VerifyingKey) -> bool {
    if all_zero(&vk.alpha_g1) || all_zero(&vk.beta_g2) || all_zero(&vk.gamma_g2) || all_zero(&vk.delta_g2) {
        return false;
    }
    let mut i = 0;
    while i < vk.ic.len() {
        if all_zero(&vk.ic[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// `true` iff `delta == gamma` (a degenerate phase-2 key).
pub const fn delta_is_gamma(vk: &VerifyingKey) -> bool {
    eq(&vk.delta_g2, &vk.gamma_g2)
}

/// `true` iff `delta` is the G2 generator (an uncontributed phase-2 key).
pub const fn delta_is_g2_generator(vk: &VerifyingKey) -> bool {
    eq(&vk.delta_g2, &G2_GENERATOR)
}

/// `true` iff `vk_delta_2` equals the `DEVNET_TEST_ONLY` key's.
pub const fn has_devnet_test_only_delta(vk: &VerifyingKey) -> bool {
    eq(&vk.delta_g2, &DEVNET_TEST_ONLY_DELTA_G2)
}

/// `true` iff the canonical digest equals the `DEVNET_TEST_ONLY` key's.
pub const fn has_devnet_test_only_digest(vk: &VerifyingKey) -> bool {
    eq(&canonical_digest(vk), &DEVNET_TEST_ONLY_VK_DIGEST)
}

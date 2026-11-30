// SPDX-License-Identifier: MIT OR Apache-2.0
//! SHA-256 and `Truncate248_MSB`.
//!
//! On SBPF, [`sha256v`] is the `sol_sha256` syscall; on host targets it is the
//! `sha2` crate, through `solana-sha256-hasher`, which is the same switch the
//! Solana SDK uses. Both produce standard SHA-256.

/// `SHA256(parts[0] || parts[1] || ...)`.
#[inline]
pub fn sha256v(parts: &[&[u8]]) -> [u8; 32] {
    solana_sha256_hasher::hashv(parts).to_bytes()
}

/// `Truncate248_MSB(H) = [0x00, H[0], ..., H[30]]` (`PROTOCOL_POOL.md` Section 2.2).
///
/// Read as a 32-byte big-endian BN254 scalar, the result keeps the 248 most
/// significant bits of `H` and is always `< 2^248 < R_BN254`.
#[inline]
pub const fn truncate248_msb(h: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 31 {
        out[i + 1] = h[i];
        i += 1;
    }
    out
}

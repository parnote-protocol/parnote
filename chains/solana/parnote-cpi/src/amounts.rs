// SPDX-License-Identifier: MIT OR Apache-2.0
//! `packed_amounts` (`PROTOCOL_POOL.md` Section 7.1).

/// `packed_amounts = public_in + public_out * 2^64 + fee * 2^128` as a 32-byte
/// big-endian scalar: bytes `[0, 8)` zero, `[8, 16)` `fee`, `[16, 24)`
/// `public_out`, `[24, 32)` `public_in`, each big-endian.
///
/// The value is at most `2^192 - 1 < R_BN254`, so it is always canonical.
#[inline]
pub const fn pack_amounts(public_in: u64, public_out: u64, fee: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    let f = fee.to_be_bytes();
    let o = public_out.to_be_bytes();
    let i = public_in.to_be_bytes();
    let mut k = 0;
    while k < 8 {
        out[8 + k] = f[k];
        out[16 + k] = o[k];
        out[24 + k] = i[k];
        k += 1;
    }
    out
}

/// Inverse of [`pack_amounts`]: `Some((public_in, public_out, fee))`, or `None`
/// if bytes `[0, 8)` are not zero (the value is not in the image of the packing).
#[inline]
pub const fn unpack_amounts(p: &[u8; 32]) -> Option<(u64, u64, u64)> {
    let mut k = 0;
    while k < 8 {
        if p[k] != 0 {
            return None;
        }
        k += 1;
    }
    Some((be_u64(p, 24), be_u64(p, 16), be_u64(p, 8)))
}

#[inline]
const fn be_u64(p: &[u8; 32], off: usize) -> u64 {
    let mut b = [0u8; 8];
    let mut k = 0;
    while k < 8 {
        b[k] = p[off + k];
        k += 1;
    }
    u64::from_be_bytes(b)
}

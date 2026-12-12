// SPDX-License-Identifier: MIT OR Apache-2.0
//! secp256k1 scalar algebra and `mul_base_eq` over `sol_secp256k1_recover`
//! (`ESCROW_SECP256K1.md` Section 6).
//!
//! Promoted unchanged from the `KS-SECP` probe (`KS_SECP256K1_REPORT.md`).
//!
//! `mul_base_eq(u, U)` decides `u * G == U` for a canonical scalar `u` and a
//! SEC1 compressed point `U` with one `secp256k1_recover` syscall:
//!
//! 1. `scalar_is_canonical(u)`: `1 <= u256_be(u) < N`.
//! 2. `sig_s = u * G_x mod N` ([`mul_mod_n`]: schoolbook `4 x 4 -> 8` limbs,
//!    then three folding rounds with `c = 2^256 - N` and the mandatory
//!    257th-bit carry check before the final conditional subtraction).
//! 3. Unconditional low-S normalization: `(sig_s, v = 0)` if `sig_s <= N / 2`,
//!    otherwise `(N - sig_s, v = 1)`.
//! 4. `secp256k1_recover(hash = [0; 32], v, G_x || call_s)`. With `z = 0` and
//!    `r = G_x`, the recovered key is `r^-1 * (s * R) = u * G`, where `R = G`
//!    for `v = 0` (`G_y` is even) and `R = -G` for `v = 1`.
//! 5. The recovered `(qx, qy)` must satisfy `qx == U[1..33]` and
//!    `qy` parity `== U[0] & 1`.
//!
//! Every function except [`SyscallSecp`] is pure, allocation-free and free of
//! syscalls, so Kani can reason about it without importing any curve code.

/// The group order `N`, big-endian.
pub const N_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc,
    0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];
/// `floor(N / 2)`, big-endian (the low-S bound).
pub const HALF_N_BE: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x5d, 0x57, 0x6e,
    0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];
/// The field prime `P = 2^256 - 2^32 - 977`, big-endian.
pub const P_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
];
/// The x-coordinate of the base point `G`, big-endian.
pub const G_X_BE: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc,
    0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];
/// `N` as little-endian 64-bit limbs.
pub const N_LIMBS: [u64; 4] = limbs_from_be(&N_BE);
/// `G_x` as little-endian 64-bit limbs.
pub const G_X_LIMBS: [u64; 4] = limbs_from_be(&G_X_BE);
/// `c = 2^256 - N = 0x1_45512319_50B75FC4_402DA173_2FC9BEBF` (129 bits), little-endian limbs.
pub const C_LIMBS: [u64; 3] = [0x402d_a173_2fc9_bebf, 0x4551_2319_50b7_5fc4, 0x1];

const _: () = {
    // `N + c == 2^256`: the low four limbs of the sum are zero with a final carry of 1.
    let mut carry: u128 = 0;
    let mut i = 0;
    while i < 4 {
        let c = if i < 3 { C_LIMBS[i] } else { 0 };
        let t = N_LIMBS[i] as u128 + c as u128 + carry;
        assert!(t as u64 == 0);
        carry = t >> 64;
        i += 1;
    }
    assert!(carry == 1);
    // `HALF_N == floor(N / 2)`.
    let h = limbs_from_be(&HALF_N_BE);
    assert!(h[0] == (N_LIMBS[0] >> 1) | (N_LIMBS[1] << 63));
    assert!(h[1] == (N_LIMBS[1] >> 1) | (N_LIMBS[2] << 63));
    assert!(h[2] == (N_LIMBS[2] >> 1) | (N_LIMBS[3] << 63));
    assert!(h[3] == N_LIMBS[3] >> 1);
    // `G_x < N` and `G_x != 0`, so `u * G_x mod N != 0` for every `u` in `1..N`.
    assert!(lt_be(&G_X_BE, &N_BE) && !is_zero32(&G_X_BE));
};

/// Big-endian bytes to little-endian 64-bit limbs.
#[inline]
pub const fn limbs_from_be(b: &[u8; 32]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut i = 0;
    while i < 4 {
        let mut v = 0u64;
        let mut k = 0;
        while k < 8 {
            v = (v << 8) | b[(3 - i) * 8 + k] as u64;
            k += 1;
        }
        out[i] = v;
        i += 1;
    }
    out
}

/// Little-endian 64-bit limbs to big-endian bytes.
#[inline]
pub const fn be_from_limbs(l: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 4 {
        let bytes = l[i].to_be_bytes();
        let mut k = 0;
        while k < 8 {
            out[(3 - i) * 8 + k] = bytes[k];
            k += 1;
        }
        i += 1;
    }
    out
}

/// `a < b` for 32-byte big-endian unsigned integers.
#[inline]
pub const fn lt_be(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut i = 0;
    while i < 32 {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
        i += 1;
    }
    false
}

/// `a == 0`.
#[inline]
pub const fn is_zero32(a: &[u8; 32]) -> bool {
    let mut i = 0;
    while i < 32 {
        if a[i] != 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// `a == b`.
#[inline]
pub const fn eq32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut i = 0;
    while i < 32 {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Section 6 item 1: `1 <= u256_be(s) < N`.
#[inline]
pub const fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    !is_zero32(s) && lt_be(s, &N_BE)
}

/// `1 <= u256_be(x) < P` (a canonical, non-zero field element).
#[inline]
pub const fn x_is_canonical(x: &[u8; 32]) -> bool {
    !is_zero32(x) && lt_be(x, &P_BE)
}

/// The x-coordinate bytes `p[1..33]` of a SEC1 compressed point.
#[inline]
pub const fn compressed_x(p: &[u8; 33]) -> [u8; 32] {
    let mut x = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        x[i] = p[i + 1];
        i += 1;
    }
    x
}

/// Encoding-level check of a SEC1 compressed point (Section 3): prefix `0x02`
/// or `0x03` and `1 <= x < P`. Whether `x` is on the curve is not checked here
/// (the swap terms deliberately make no `point_check` syscall); an off-curve
/// key simply never matches in [`mul_base_eq`].
#[inline]
pub const fn compressed_is_canonical(p: &[u8; 33]) -> bool {
    (p[0] == 0x02 || p[0] == 0x03) && x_is_canonical(&compressed_x(p))
}

/// Schoolbook `4 x 4 -> 8` limb product (512 bits).
#[inline]
pub const fn mul_wide(a: &[u64; 4], b: &[u64; 4]) -> [u64; 8] {
    let mut out = [0u64; 8];
    let mut i = 0;
    while i < 4 {
        let mut carry: u128 = 0;
        let mut j = 0;
        while j < 4 {
            let t = (a[i] as u128) * (b[j] as u128) + out[i + j] as u128 + carry;
            out[i + j] = t as u64;
            carry = t >> 64;
            j += 1;
        }
        out[i + 4] = carry as u64;
        i += 1;
    }
    out
}

/// One folding round: `lo + hi * c` into `O` limbs, using `2^256 == c (mod N)`.
///
/// Returns the result and the carry out of limb `O - 1` (always `0` for the
/// three rounds of [`mul_mod_n`]; a non-zero value makes it fail closed).
#[inline]
pub const fn fold<const H: usize, const O: usize>(lo: &[u64; 4], hi: &[u64; H]) -> ([u64; O], u64) {
    let mut out = [0u64; O];
    let mut i = 0;
    while i < 4 && i < O {
        out[i] = lo[i];
        i += 1;
    }
    let mut overflow = 0u64;
    let mut i = 0;
    while i < H {
        let mut carry: u128 = 0;
        let mut j = 0;
        while j < 3 {
            let k = i + j;
            if k < O {
                let t = (hi[i] as u128) * (C_LIMBS[j] as u128) + out[k] as u128 + carry;
                out[k] = t as u64;
                carry = t >> 64;
            } else {
                // A non-zero partial product beyond the output width is an overflow.
                overflow |= ((hi[i] as u128) * (C_LIMBS[j] as u128) + carry != 0) as u64;
                carry = 0;
            }
            j += 1;
        }
        let mut k = i + 3;
        while k < O {
            let t = out[k] as u128 + carry;
            out[k] = t as u64;
            carry = t >> 64;
            k += 1;
        }
        overflow |= carry as u64;
        i += 1;
    }
    (out, overflow)
}

/// Round 1: `P_1 = lo(P_0) + hi(P_0) * c < 2^386` (7 limbs).
#[inline]
pub const fn fold_round1(p0: &[u64; 8]) -> ([u64; 7], u64) {
    fold::<4, 7>(&[p0[0], p0[1], p0[2], p0[3]], &[p0[4], p0[5], p0[6], p0[7]])
}

/// Round 2: `P_2 = lo(P_1) + hi(P_1) * c < 2^260` (5 limbs, limb 4 `< 16`).
#[inline]
pub const fn fold_round2(p1: &[u64; 7]) -> ([u64; 5], u64) {
    fold::<3, 5>(&[p1[0], p1[1], p1[2], p1[3]], &[p1[4], p1[5], p1[6]])
}

/// Round 3: `P_3 = lo(P_2) + hi(P_2) * c < 2^256 + 16 * c < 2 * N`. Returns the
/// low 256 bits and bit 256 (the 257th-bit carry, `0` or `1`).
#[inline]
pub const fn fold_round3(p2: &[u64; 5]) -> ([u64; 4], u64, u64) {
    let (r, overflow) = fold::<1, 5>(&[p2[0], p2[1], p2[2], p2[3]], &[p2[4]]);
    ([r[0], r[1], r[2], r[3]], r[4], overflow)
}

/// `a >= b` for little-endian limbs.
#[inline]
pub const fn ge_256(a: &[u64; 4], b: &[u64; 4]) -> bool {
    let mut i = 4;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

/// `a - b mod 2^256`.
#[inline]
pub const fn sub_256(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    let mut i = 0;
    while i < 4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = (b1 | b2) as u64;
        i += 1;
    }
    out
}

/// Final conditional subtraction on `P_3 = carry * 2^256 + lo < 2 * N`. The
/// carry MUST be checked before truncating to 256 bits: dropping bit 256 would
/// leave the result off by `c`.
#[inline]
pub const fn reduce_once(lo: &[u64; 4], carry: u64) -> [u64; 4] {
    if carry != 0 || ge_256(lo, &N_LIMBS) { sub_256(lo, &N_LIMBS) } else { *lo }
}

/// `a * b mod N` for `a, b < 2^256`, or `None` if a folding round overflowed
/// its width (unreachable; fail closed).
#[inline]
pub const fn mul_mod_n(a: &[u64; 4], b: &[u64; 4]) -> Option<[u64; 4]> {
    let p0 = mul_wide(a, b);
    let (p1, o1) = fold_round1(&p0);
    let (p2, o2) = fold_round2(&p1);
    let (lo, carry, o3) = fold_round3(&p2);
    if o1 != 0 || o2 != 0 || o3 != 0 || carry > 1 {
        return None;
    }
    Some(reduce_once(&lo, carry))
}

/// `(u * G_x) mod N` as big-endian bytes.
#[inline]
pub const fn sig_s_for(u: &[u8; 32]) -> Option<[u8; 32]> {
    match mul_mod_n(&limbs_from_be(u), &G_X_LIMBS) {
        Some(s) => Some(be_from_limbs(&s)),
        None => None,
    }
}

/// Section 6 item 3: unconditional low-S normalization. Returns `(call_s, v)`:
/// `(sig_s, 0)` if `sig_s <= floor(N / 2)`, otherwise `(N - sig_s, 1)`.
#[inline]
pub const fn low_s(sig_s: &[u8; 32]) -> ([u8; 32], u8) {
    if !lt_be(&HALF_N_BE, sig_s) { (*sig_s, 0) } else { (be_from_limbs(&sub_256(&N_LIMBS, &limbs_from_be(sig_s))), 1) }
}

/// The 64-byte recover signature `G_x || call_s`.
#[inline]
pub const fn recover_signature(call_s: &[u8; 32]) -> [u8; 64] {
    let mut sig = [0u8; 64];
    let mut i = 0;
    while i < 32 {
        sig[i] = G_X_BE[i];
        sig[32 + i] = call_s[i];
        i += 1;
    }
    sig
}

/// The secp256k1 operation the state machine needs: public key recovery with
/// a zero message hash. Production: [`SyscallSecp`]. Kani harnesses substitute
/// a model, so no curve code is ever imported into CBMC.
pub trait Secp256k1Group {
    /// `secp256k1_recover([0; 32], v, sig)`: the uncompressed `x || y`
    /// (64 bytes, big-endian) of the recovered key, or `None` on any error.
    fn recover_zero_hash(&self, v: u8, sig: &[u8; 64]) -> Option<[u8; 64]>;
}

/// `u * G == U` (Section 6). `false` for a non-canonical `u`, a non-canonical
/// `U` encoding, a recovery error, or a mismatch.
pub fn mul_base_eq<G: Secp256k1Group>(g: &G, u: &[u8; 32], expected: &[u8; 33]) -> bool {
    if !scalar_is_canonical(u) || !compressed_is_canonical(expected) {
        return false;
    }
    let Some(sig_s) = sig_s_for(u) else {
        return false;
    };
    let (call_s, v) = low_s(&sig_s);
    let sig = recover_signature(&call_s);
    match g.recover_zero_hash(v, &sig) {
        Some(q) => {
            let mut qx = [0u8; 32];
            qx.copy_from_slice(&q[..32]);
            eq32(&qx, &compressed_x(expected)) && (q[63] & 1) == (expected[0] & 1)
        }
        None => false,
    }
}

/// The production group: the `sol_secp256k1_recover` syscall on SBPF; on host
/// the `solana-secp256k1-recover` `k256` implementation of the same function.
#[derive(Clone, Copy, Debug, Default)]
pub struct SyscallSecp;

impl Secp256k1Group for SyscallSecp {
    #[inline]
    fn recover_zero_hash(&self, v: u8, sig: &[u8; 64]) -> Option<[u8; 64]> {
        solana_secp256k1_recover::secp256k1_recover(&[0u8; 32], v, sig).ok().map(|k| k.to_bytes())
    }
}

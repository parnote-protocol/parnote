// SPDX-License-Identifier: MIT OR Apache-2.0
//! Ed25519 rules of `ESCROW_ED25519.md` Section 4.
//!
//! The byte-level rules (canonical `y < p`, the `-0` rule, `1 <= s <= l - 1`)
//! are pure `const fn`s with no syscall, so Kani can prove them directly
//! (Phase 2.3, `kani_ed25519_scalar_and_canonical_point_checks`). The group
//! operations go through [`Ed25519Group`]; [`SyscallCurve`] implements it with
//! the `sol_curve_group_op` syscall on SBPF and with the validator's own
//! `curve25519-dalek` code on host (`solana-curve25519`), so host tests run
//! exactly the syscall semantics measured live in KS1.
//!
//! `escrow_point_check(P)` (Section 4.1) is implemented as:
//!
//! 1. `y < p` on the 255-bit `y` field ([`y_is_canonical`]);
//! 2. no `-0` encoding ([`is_negative_zero`]);
//! 3. `P != O` (byte comparison, sound because 1 and 2 make the encoding unique);
//! 4. `add(mul(l - 1, P), P) == O`. The `mul` syscall fails on any encoding that
//!    does not decode on the curve, which is check 2 of Section 4.1.
//!
//! The redundant `validate_edwards` and `add(P, O)` calls are not made (KS1:
//! `2,528 CU` per opening).

#![forbid(unsafe_code)]

use solana_curve25519::{
    edwards::{PodEdwardsPoint, add_edwards, multiply_edwards},
    scalar::PodScalar,
};

/// The Ed25519 group order `l = 2^252 + 27742317777372353535851937790883648493`, little-endian.
pub const L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];
/// `l - 1`, little-endian.
pub const L_MINUS_1_LE: [u8; 32] = [
    0xec, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];
/// The field prime `p = 2^255 - 19`, little-endian.
pub const P_LE: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];
/// `p - 1`, little-endian (the `y` of the order-2 point).
pub const P_MINUS_1_LE: [u8; 32] = [
    0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];
/// The canonical encoding of the identity `O` (`y = 1`, sign `0`).
pub const IDENTITY: [u8; 32] = {
    let mut o = [0u8; 32];
    o[0] = 1;
    o
};
/// The canonical encoding of the Ed25519 base point `G`.
pub const BASEPOINT: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// `a < b` for 32-byte little-endian unsigned integers.
#[inline]
pub const fn lt_le(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut i = 32;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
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

/// The 255-bit `y` field: the bytes with bit 7 of `bytes[31]` cleared.
#[inline]
pub const fn y_field(p: &[u8; 32]) -> [u8; 32] {
    let mut y = *p;
    y[31] &= 0x7f;
    y
}

/// Section 4.1 item 1: `y < p`.
#[inline]
pub const fn y_is_canonical(p: &[u8; 32]) -> bool {
    lt_le(&y_field(p), &P_LE)
}

/// Section 4.1 item 3: `(y == 1 || y == p - 1) && (bytes[31] & 0x80 != 0)`.
#[inline]
pub const fn is_negative_zero(p: &[u8; 32]) -> bool {
    let y = y_field(p);
    (p[31] & 0x80) != 0 && (eq32(&y, &IDENTITY) || eq32(&y, &P_MINUS_1_LE))
}

/// Items 1 and 3 together: the encoding is the canonical re-encoding of its point
/// (for encodings that decode at all).
#[inline]
pub const fn encoding_is_canonical(p: &[u8; 32]) -> bool {
    y_is_canonical(p) && !is_negative_zero(p)
}

/// Section 4.3: `1 <= u256_le(s) <= l - 1`.
#[inline]
pub const fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    let mut zero = true;
    let mut i = 0;
    while i < 32 {
        zero &= s[i] == 0;
        i += 1;
    }
    !zero && lt_le(s, &L_LE)
}

/// The encoding of `-P` for a canonical encoding of a point with `x != 0`: the
/// sign bit flipped (`-x mod p` has the opposite parity for `x != 0`). Points
/// with `x = 0` (the identity and the order-2 point) never pass
/// `escrow_point_check`, so the rogue-key rule only applies this to points with
/// `x != 0`.
#[inline]
pub const fn negate_encoding(p: &[u8; 32]) -> [u8; 32] {
    let mut n = *p;
    n[31] ^= 0x80;
    n
}

/// The prime-order group operations the state machine needs (Section 4).
///
/// Production: [`SyscallCurve`]. Tests and Kani harnesses may substitute a model.
pub trait Ed25519Group {
    /// `escrow_point_check(P)` (Section 4.1).
    fn point_check(&self, p: &[u8; 32]) -> bool;
    /// `a + b`, or `None` if either input does not decode.
    fn add(&self, a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]>;
    /// `-a` for a point that passed [`Ed25519Group::point_check`].
    fn neg(&self, a: &[u8; 32]) -> [u8; 32];
    /// `a == O`.
    fn is_identity(&self, a: &[u8; 32]) -> bool;
    /// `1 <= s <= l - 1` (Section 4.3).
    fn scalar_canonical(&self, s: &[u8; 32]) -> bool;
    /// `s * G`, or `None` if the syscall rejects `s` (`s >= l`).
    fn mul_base(&self, s: &[u8; 32]) -> Option<[u8; 32]>;
}

/// The production group: curve25519 syscalls (SBPF) or the validator's
/// reference implementation of them (host).
#[derive(Clone, Copy, Debug, Default)]
pub struct SyscallCurve;

impl Ed25519Group for SyscallCurve {
    fn point_check(&self, p: &[u8; 32]) -> bool {
        if !encoding_is_canonical(p) || eq32(p, &IDENTITY) {
            return false;
        }
        let pod = PodEdwardsPoint(*p);
        match multiply_edwards(&PodScalar(L_MINUS_1_LE), &pod) {
            Some(m) => matches!(add_edwards(&m, &pod), Some(s) if eq32(&s.0, &IDENTITY)),
            None => false,
        }
    }

    #[inline]
    fn add(&self, a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
        add_edwards(&PodEdwardsPoint(*a), &PodEdwardsPoint(*b)).map(|q| q.0)
    }

    #[inline]
    fn neg(&self, a: &[u8; 32]) -> [u8; 32] {
        negate_encoding(a)
    }

    #[inline]
    fn is_identity(&self, a: &[u8; 32]) -> bool {
        eq32(a, &IDENTITY)
    }

    #[inline]
    fn scalar_canonical(&self, s: &[u8; 32]) -> bool {
        scalar_is_canonical(s)
    }

    #[inline]
    fn mul_base(&self, s: &[u8; 32]) -> Option<[u8; 32]> {
        multiply_edwards(&PodScalar(*s), &PodEdwardsPoint(BASEPOINT)).map(|q| q.0)
    }
}

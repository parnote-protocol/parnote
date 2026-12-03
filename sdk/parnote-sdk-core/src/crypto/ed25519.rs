// SPDX-License-Identifier: MIT OR Apache-2.0
//! Ed25519 swap-key rules of `ESCROW_ED25519.md` Sections 4 and 9.

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_TABLE,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
    traits::Identity,
};
use sha3::{Digest, Keccak256};
use zeroize::Zeroize;

use crate::{
    consts::{ED25519_L_LE, VIEW_TAG},
    error::{Result, err},
};

/// `p = 2^255 - 19`, little-endian.
const P_LE: [u8; 32] = {
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

/// `a < b` for 32-byte little-endian integers.
pub fn lt_le(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// `escrow_point_check(P)` (Section 4.1): `y < p`, decodes, not a `-0`
/// encoding, not the identity, prime-order subgroup.
pub fn point_check(b: &[u8; 32]) -> bool {
    decode_checked(b).is_some()
}

/// Decodes a point that passes [`point_check`].
pub fn decode_checked(b: &[u8; 32]) -> Option<EdwardsPoint> {
    let mut y = *b;
    y[31] &= 0x7f;
    if !lt_le(&y, &P_LE) {
        return None;
    }
    let pt = CompressedEdwardsY(*b).decompress()?;
    let mut one = [0u8; 32];
    one[0] = 1;
    let mut p_minus_1 = P_LE;
    p_minus_1[0] -= 1;
    if (y == one || y == p_minus_1) && b[31] & 0x80 != 0 {
        return None;
    }
    if pt == EdwardsPoint::identity() || !pt.is_torsion_free() {
        return None;
    }
    Some(pt)
}

/// `1 <= u256_le(s) <= l - 1` (Section 4.3).
pub fn scalar_canonical(s: &[u8; 32]) -> bool {
    *s != [0u8; 32] && lt_le(s, &ED25519_L_LE)
}

/// The revealed-scalar check: canonical and `s * G == S`.
pub fn scalar_matches(s: &[u8; 32], point: &[u8; 32]) -> bool {
    scalar_canonical(s) && mul_base(&Scalar::from_bytes_mod_order(*s)) == *point
}

/// `s * G`, compressed.
pub fn mul_base(s: &Scalar) -> [u8; 32] {
    (ED25519_BASEPOINT_TABLE * s).compress().to_bytes()
}

/// `H_s(x) = sc_reduce32(Keccak256(x))` (Section 9.1).
pub fn h_s(parts: &[&[u8]]) -> Scalar {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    let mut d: [u8; 32] = h.finalize().into();
    let s = Scalar::from_bytes_mod_order(d);
    d.zeroize();
    s
}

/// Plain Keccak-256 (CryptoNote `cn_fast_hash`).
pub fn keccak256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Swap role of a key pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SwapRole {
    Alice,
    Bob,
}

/// The two secret scalars of one party for one swap (Section 9.2).
#[derive(Clone)]
pub struct SwapScalars {
    pub s: Scalar,
    pub u: Scalar,
}

impl core::fmt::Debug for SwapScalars {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SwapScalars(<redacted>)")
    }
}

impl Drop for SwapScalars {
    fn drop(&mut self) {
        self.s.zeroize();
        self.u.zeroize();
    }
}

impl SwapScalars {
    /// `s = H_s("parnote-s{a,b}-v3" || seed || program_id || salt)` and the `u` analogue.
    /// Returns `None` if either scalar is zero (the caller draws a new salt).
    pub fn derive(role: SwapRole, seed: &[u8; 32], program_id: &[u8; 32], salt: &[u8; 16]) -> Option<Self> {
        let (ts, tu): (&[u8], &[u8]) = match role {
            SwapRole::Alice => (b"parnote-sa-v3", b"parnote-ua-v3"),
            SwapRole::Bob => (b"parnote-sb-v3", b"parnote-ub-v3"),
        };
        let s = h_s(&[ts, seed, program_id, salt]);
        let u = h_s(&[tu, seed, program_id, salt]);
        if s == Scalar::ZERO || u == Scalar::ZERO {
            return None;
        }
        Some(SwapScalars { s, u })
    }

    pub fn spend_pub(&self) -> [u8; 32] {
        mul_base(&self.s)
    }

    pub fn view_pub(&self) -> [u8; 32] {
        mul_base(&self.u)
    }
}

/// Rogue-key rule (Section 4.2): reject `S_b == S_a`, `S_b == -S_a`, `S_a + S_b == O`.
pub fn split_ok(s_a: &[u8; 32], s_b: &[u8; 32]) -> bool {
    let (Some(a), Some(b)) = (decode_checked(s_a), decode_checked(s_b)) else {
        return false;
    };
    a != b && a != -b && a + b != EdwardsPoint::identity()
}

/// `S = S_a + S_b` for two checked points.
pub fn split_sum(s_a: &[u8; 32], s_b: &[u8; 32]) -> Result<[u8; 32]> {
    if !split_ok(s_a, s_b) {
        return Err(err!(Crypto, "split keys fail the point check or the rogue-key rule"));
    }
    let a = decode_checked(s_a).expect("checked");
    let b = decode_checked(s_b).expect("checked");
    Ok((a + b).compress().to_bytes())
}

/// View-ECDH key `v` (Section 9.3). `u_self` is this party's `u`, and
/// `(u_a_pub, u_b_pub)` are `U_a`, `U_b` in that order. The counterparty key
/// passes `escrow_point_check` before the multiplication.
pub fn view_key(u_self: &Scalar, u_counterparty: &[u8; 32], u_a_pub: &[u8; 32], u_b_pub: &[u8; 32]) -> Result<Scalar> {
    let cp = decode_checked(u_counterparty).ok_or_else(|| err!(Crypto, "counterparty U fails escrow_point_check"))?;
    // The ECDH output `Z_uv` is secret: zeroized on drop.
    let z = zeroize::Zeroizing::new((cp * u_self).compress().to_bytes());
    let z = &*z;
    let v = h_s(&[VIEW_TAG, z, u_a_pub, u_b_pub]);
    if v != Scalar::ZERO {
        return Ok(v);
    }
    // Probability 2^-252: append exactly one counter byte to the original preimage (15-byte tag plus 96 bytes; the frozen prose says 110 and 111 bytes, the formula gives 111 and 112).
    for ctr in 1u8..=255 {
        let v = h_s(&[VIEW_TAG, z, u_a_pub, u_b_pub, &[ctr]]);
        if v != Scalar::ZERO {
            return Ok(v);
        }
    }
    Err(err!(Crypto, "no non-zero view key"))
}

/// Same as [`view_key`] but with an injectable hash, so tests can force `v == 0`
/// and check the single-byte-replaced 111-byte retry preimage.
pub fn view_key_with(
    z: &[u8; 32],
    u_a_pub: &[u8; 32],
    u_b_pub: &[u8; 32],
    hash: impl Fn(&[&[u8]]) -> Scalar,
) -> Result<(Scalar, Option<u8>)> {
    let v = hash(&[VIEW_TAG, z, u_a_pub, u_b_pub]);
    if v != Scalar::ZERO {
        return Ok((v, None));
    }
    for ctr in 1u8..=255 {
        let v = hash(&[VIEW_TAG, z, u_a_pub, u_b_pub, &[ctr]]);
        if v != Scalar::ZERO {
            return Ok((v, Some(ctr)));
        }
    }
    Err(err!(Crypto, "no non-zero view key"))
}

/// Canonical little-endian scalar bytes to a `Scalar` (rejects `0` and `>= l`).
pub fn scalar_from_canonical(s: &[u8; 32]) -> Result<Scalar> {
    if !scalar_canonical(s) {
        return Err(err!(Crypto, "scalar is zero or not below l"));
    }
    Ok(Scalar::from_bytes_mod_order(*s))
}

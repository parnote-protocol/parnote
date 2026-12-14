// SPDX-License-Identifier: MIT OR Apache-2.0
//! secp256k1 primitives of the Taproot Key Handover (`ESCROW_SECP256K1.md`
//! Sections 4, 8, 8.2 and 8.6), on `k256`: canonical scalars and SEC1 points,
//! BIP340 signatures, BIP327 `KeyAgg([U_a, U_b])`, the single CLTV Tapleaf,
//! the BIP341 tweak, the P2TR output key and its key-path secret `d_Q`, and
//! the negotiation proof of knowledge `"parnote-secp-pok-v1"`.

use alloc::vec::Vec;

use k256::{
    AffinePoint, FieldBytes, ProjectivePoint, Scalar,
    elliptic_curve::{
        PrimeField,
        point::AffineCoordinates,
        sec1::{FromSec1Point, ToSec1Point},
    },
    schnorr::{Signature, SigningKey, VerifyingKey},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Result, err};

/// The secp256k1 group order `N` (big-endian).
pub const N_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc,
    0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// The secp256k1 field prime `P` (big-endian).
pub const P_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f,
];

/// Tapleaf version of the single CLTV leaf.
pub const TAPLEAF_VERSION: u8 = 0xc0;
/// Lower and upper bounds of a time-based `t_target_refund`.
pub const MIN_T_TARGET_REFUND: i64 = 500_000_000;
pub const MAX_T_TARGET_REFUND: i64 = u32::MAX as i64;
/// BIP340 tag of the negotiation proof of knowledge (Section 8.6).
pub const SECP_POK_TAG: &str = "parnote-secp-pok-v1";
/// Length of the Section 8.6 proof context.
pub const POK_CTX_LEN: usize = 210;
/// Proof roles: Alice proves `U_a`, Bob proves `U_b`.
pub const POK_ROLE_ALICE: u8 = 0x01;
pub const POK_ROLE_BOB: u8 = 0x02;

fn lt_be(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a < b
}

/// `1 <= x < N` (the on-chain `scalar_is_canonical`).
pub fn scalar_is_canonical(b: &[u8; 32]) -> bool {
    *b != [0u8; 32] && lt_be(b, &N_BE)
}

/// `1 <= x < P` (the on-chain `x_is_canonical`).
pub fn x_is_canonical(x: &[u8; 32]) -> bool {
    *x != [0u8; 32] && lt_be(x, &P_BE)
}

/// The on-chain encoding rule of `U_a` and `U_b`: prefix `0x02` or `0x03` and a
/// canonical x-coordinate. It does not decompress (on-curve is [`point_from_compressed`]).
pub fn compressed_is_canonical(c: &[u8; 33]) -> bool {
    (c[0] == 0x02 || c[0] == 0x03) && x_is_canonical(c[1..].try_into().expect("32"))
}

/// A canonical non-zero scalar.
pub fn scalar_from_canonical(b: &[u8; 32]) -> Option<Scalar> {
    if !scalar_is_canonical(b) {
        return None;
    }
    Option::from(Scalar::from_repr(FieldBytes::from(*b)))
}

/// Big-endian bytes of a scalar.
pub fn scalar_bytes(s: &Scalar) -> [u8; 32] {
    s.to_repr().as_slice().try_into().expect("32")
}

/// A canonical SEC1 compressed encoding of a point on the curve.
pub fn point_from_compressed(c: &[u8; 33]) -> Result<AffinePoint> {
    if !compressed_is_canonical(c) {
        return Err(err!(Crypto, "secp256k1 point is not a canonical compressed encoding"));
    }
    AffinePoint::from_sec1_bytes(c).map_err(|_| err!(Crypto, "secp256k1 point is not on the curve"))
}

/// SEC1 compressed encoding.
pub fn compressed(p: &AffinePoint) -> [u8; 33] {
    p.to_sec1_point(true).as_bytes().try_into().expect("33")
}

/// x-coordinate (BIP340 x-only key).
pub fn xonly(p: &AffinePoint) -> [u8; 32] {
    p.x().as_slice().try_into().expect("32")
}

pub fn y_odd(p: &AffinePoint) -> bool {
    bool::from(p.y_is_odd())
}

/// `s * G`.
pub fn mul_base(s: &Scalar) -> AffinePoint {
    (ProjectivePoint::GENERATOR * s).to_affine()
}

/// `s * G` compressed, for a canonical secret.
pub fn public_compressed(secret: &[u8; 32]) -> Result<[u8; 33]> {
    let s = scalar_from_canonical(secret).ok_or_else(|| err!(Crypto, "secret is not a canonical scalar"))?;
    Ok(compressed(&mul_base(&s)))
}

/// BIP340 x-only public key of a canonical secret.
pub fn public_xonly(secret: &[u8; 32]) -> Result<[u8; 32]> {
    let s = scalar_from_canonical(secret).ok_or_else(|| err!(Crypto, "secret is not a canonical scalar"))?;
    Ok(xonly(&mul_base(&s)))
}

/// The point with x-coordinate `x` and even `y` (BIP340 `lift_x`).
pub fn lift_x(x: &[u8; 32]) -> Result<AffinePoint> {
    let mut c = [0x02u8; 33];
    c[1..].copy_from_slice(x);
    point_from_compressed(&c)
}

/// SHA-256 of the concatenation of `parts`.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// BIP340 tagged hash `SHA256(SHA256(tag) || SHA256(tag) || parts)`.
pub fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let t = sha256(&[tag.as_bytes()]);
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// BIP340 signature with a canonical secret. `aux_rand` MUST be fresh
/// randomness in production; vectors use `[0; 32]`.
pub fn bip340_sign(secret: &[u8; 32], msg: &[u8; 32], aux_rand: &[u8; 32]) -> Result<[u8; 64]> {
    if !scalar_is_canonical(secret) {
        return Err(err!(Crypto, "BIP340 secret is not a canonical scalar"));
    }
    let sk = SigningKey::from_bytes(&FieldBytes::from(*secret)).map_err(|_| err!(Crypto, "BIP340 secret rejected"))?;
    let sig = sk.sign_raw(msg, aux_rand).map_err(|_| err!(Crypto, "BIP340 signing failed"))?;
    let out: [u8; 64] = sig.to_bytes().as_slice().try_into().expect("64");
    // Self-verification: a fault never leaves the device as a signature.
    if !bip340_verify(&xonly(sk.verifying_key().as_affine()), msg, &out) {
        return Err(err!(Crypto, "BIP340 self-verification failed"));
    }
    Ok(out)
}

/// BIP340 verification against an x-only key.
pub fn bip340_verify(xonly_key: &[u8; 32], msg: &[u8; 32], sig: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(&FieldBytes::from(*xonly_key)) else {
        return false;
    };
    let Ok(s) = Signature::from_slice(sig) else {
        return false;
    };
    vk.verify_raw(msg, &s).is_ok()
}

/// Minimal BIP-342 `CScriptNum` push of a time-based locktime in
/// `[500_000_000, 0xFFFF_FFFF]` (Section 8 step 1).
pub fn cscriptnum_push(t: i64) -> Result<Vec<u8>> {
    if !(MIN_T_TARGET_REFUND..=MAX_T_TARGET_REFUND).contains(&t) {
        return Err(err!(Refused, "t_target_refund {t} is outside [500_000_000, u32::MAX]"));
    }
    let le = (t as u32).to_le_bytes();
    let mut v = Vec::with_capacity(6);
    if t >= 0x8000_0000 {
        v.push(0x05);
        v.extend_from_slice(&le);
        v.push(0x00);
    } else {
        v.push(0x04);
        v.extend_from_slice(&le);
    }
    Ok(v)
}

/// The Tapleaf `<terms_hash> OP_DROP <t> OP_CHECKLOCKTIMEVERIFY OP_DROP <bob_refund_xonly> OP_CHECKSIG`.
pub fn tapleaf_script(terms_hash: &[u8; 32], t_target_refund: i64, bob_refund_xonly: &[u8; 32]) -> Result<Vec<u8>> {
    let mut s = Vec::with_capacity(76);
    s.push(0x20);
    s.extend_from_slice(terms_hash);
    s.push(0x75);
    s.extend(cscriptnum_push(t_target_refund)?);
    s.extend_from_slice(&[0xb1, 0x75, 0x20]);
    s.extend_from_slice(bob_refund_xonly);
    s.push(0xac);
    Ok(s)
}

/// BIP341 `TapLeaf` hash of a leaf-version `0xc0` script (shorter than 253 bytes).
pub fn tapleaf_hash(script: &[u8]) -> [u8; 32] {
    debug_assert!(script.len() < 0xfd);
    tagged_hash("TapLeaf", &[&[TAPLEAF_VERSION, script.len() as u8], script])
}

/// BIP327 `KeyAgg([U_a, U_b])` (fixed order, no tweaks).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyAgg {
    /// Coefficient of `U_a` (`H_KeyAgg coefficient(L || U_a)`).
    pub a1: Scalar,
    /// Coefficient of `U_b` (`1`: the second distinct key).
    pub a2: Scalar,
    /// The aggregate internal key `P = a1 * U_a + a2 * U_b`.
    pub p: AffinePoint,
}

/// `KeyAgg([U_a, U_b])` with the Section 4 / Section 8.2 point checks:
/// canonical compressed encodings on the curve, `U_a != +/- U_b`, `P != O`.
pub fn key_agg(u_a: &[u8; 33], u_b: &[u8; 33]) -> Result<KeyAgg> {
    let (pa, pb) = (point_from_compressed(u_a)?, point_from_compressed(u_b)?);
    if u_a[1..] == u_b[1..] {
        return Err(err!(Crypto, "U_a == +/- U_b (rogue key, SECP-D7)"));
    }
    let l = tagged_hash("KeyAgg list", &[u_a, u_b]);
    let a1 = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(tagged_hash("KeyAgg coefficient", &[&l, u_a]))))
        .ok_or_else(|| err!(Crypto, "KeyAgg coefficient is not below N"))?;
    let a2 = Scalar::ONE;
    let p = ProjectivePoint::from(pa) * a1 + ProjectivePoint::from(pb) * a2;
    if p == ProjectivePoint::IDENTITY {
        return Err(err!(Crypto, "aggregate key P is the point at infinity"));
    }
    Ok(KeyAgg { a1, a2, p: p.to_affine() })
}

/// The P2TR lock output of one swap (Section 8 step 1, Section 8.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaprootOutput {
    pub key_agg: KeyAgg,
    pub leaf_script: Vec<u8>,
    pub leaf_hash: [u8; 32],
    /// The BIP341 tweak `t = H_TapTweak(x(P) || leaf_hash)` (`t < N`).
    pub tweak: Scalar,
    /// The output key `Q = lift_x(x(P)) + t * G`.
    pub q: AffinePoint,
}

impl TaprootOutput {
    /// Reconstructs the output from the public recovery fields alone.
    pub fn new(
        u_a: &[u8; 33],
        u_b: &[u8; 33],
        terms_hash: &[u8; 32],
        t_target_refund: i64,
        bob_refund_xonly: &[u8; 32],
    ) -> Result<Self> {
        if !x_is_canonical(bob_refund_xonly) || bob_refund_xonly[..] == u_a[1..] || bob_refund_xonly[..] == u_b[1..] {
            return Err(err!(Crypto, "bob_refund_xonly is not a canonical key distinct from U_a and U_b"));
        }
        lift_x(bob_refund_xonly).map_err(|_| err!(Crypto, "bob_refund_xonly is not on the curve"))?;
        let key_agg = key_agg(u_a, u_b)?;
        let leaf_script = tapleaf_script(terms_hash, t_target_refund, bob_refund_xonly)?;
        let leaf_hash = tapleaf_hash(&leaf_script);
        let px = xonly(&key_agg.p);
        let tweak =
            Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(tagged_hash("TapTweak", &[&px, &leaf_hash]))))
                .ok_or_else(|| err!(Crypto, "TapTweak is not below N"))?;
        let q = ProjectivePoint::from(lift_x(&px)?) + ProjectivePoint::GENERATOR * tweak;
        if q == ProjectivePoint::IDENTITY {
            return Err(err!(Crypto, "output key Q is the point at infinity"));
        }
        Ok(TaprootOutput { key_agg, leaf_script, leaf_hash, tweak, q: q.to_affine() })
    }

    pub fn internal_xonly(&self) -> [u8; 32] {
        xonly(&self.key_agg.p)
    }

    pub fn output_xonly(&self) -> [u8; 32] {
        xonly(&self.q)
    }

    /// `0x51 0x20 || x(Q)`.
    pub fn script_pubkey(&self) -> [u8; 34] {
        let mut s = [0u8; 34];
        s[0] = 0x51;
        s[1] = 0x20;
        s[2..].copy_from_slice(&self.output_xonly());
        s
    }

    /// `(0xc0 | parity(Q)) || x(P)`: a single leaf, empty Merkle path.
    pub fn control_block(&self) -> [u8; 33] {
        let mut c = [0u8; 33];
        c[0] = TAPLEAF_VERSION | y_odd(&self.q) as u8;
        c[1..].copy_from_slice(&self.internal_xonly());
        c
    }

    /// `d_Q = g * (a1 * u_a + a2 * u_b) + t` (Section 8.2 steps 2 to 4), with
    /// `x(d_Q * G) == x(Q)` checked. BIP340 signing applies the parity of `Q`.
    pub fn spend_key(&self, u_a: &[u8; 32], u_b: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let sa = scalar_from_canonical(u_a).ok_or_else(|| err!(Crypto, "u_a is not a canonical scalar"))?;
        let sb = scalar_from_canonical(u_b).ok_or_else(|| err!(Crypto, "u_b is not a canonical scalar"))?;
        let mut d = self.key_agg.a1 * sa + self.key_agg.a2 * sb;
        if y_odd(&self.key_agg.p) {
            d = -d;
        }
        let d_q = d + self.tweak;
        if bool::from(d_q.is_zero()) || xonly(&mul_base(&d_q)) != self.output_xonly() {
            return Err(err!(Crypto, "reconstructed d_Q does not open the output key"));
        }
        Ok(Zeroizing::new(scalar_bytes(&d_q)))
    }

    /// `true` iff a control block commits to this output (parity and internal key).
    pub fn control_block_commits(&self, control: &[u8]) -> bool {
        control.len() == 33 && control == self.control_block()
    }
}

/// The 210-byte proof context of Section 8.6.
#[allow(clippy::too_many_arguments)]
pub fn pok_context(
    asset_chain_tag: &[u8; 16],
    target_network_id: &[u8; 32],
    escrow_program_id: &[u8; 32],
    alice_salt: &[u8; 16],
    bob_salt: &[u8; 16],
    u_a: &[u8; 33],
    u_b: &[u8; 33],
    bob_refund_xonly: &[u8; 32],
) -> [u8; POK_CTX_LEN] {
    let mut c = [0u8; POK_CTX_LEN];
    let mut at = 0;
    for part in [
        &asset_chain_tag[..],
        &target_network_id[..],
        &escrow_program_id[..],
        &alice_salt[..],
        &bob_salt[..],
        &u_a[..],
        &u_b[..],
        &bob_refund_xonly[..],
    ] {
        c[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    debug_assert_eq!(at, POK_CTX_LEN);
    c
}

/// `H_tag("parnote-secp-pok-v1", role || ctx)`.
pub fn pok_message(role: u8, ctx: &[u8; POK_CTX_LEN]) -> Result<[u8; 32]> {
    if role != POK_ROLE_ALICE && role != POK_ROLE_BOB {
        return Err(err!(Crypto, "invalid PoK role {role}"));
    }
    Ok(tagged_hash(SECP_POK_TAG, &[&[role], ctx]))
}

/// The proven key of a role in the context.
fn pok_key(role: u8, ctx: &[u8; POK_CTX_LEN]) -> Result<[u8; 33]> {
    let at = match role {
        POK_ROLE_ALICE => 112,
        POK_ROLE_BOB => 145,
        _ => return Err(err!(Crypto, "invalid PoK role {role}")),
    };
    Ok(ctx[at..at + 33].try_into().expect("33"))
}

/// Proves knowledge of `secret` for the role's key in `ctx`.
pub fn pok_sign(secret: &[u8; 32], role: u8, ctx: &[u8; POK_CTX_LEN], aux_rand: &[u8; 32]) -> Result<[u8; 64]> {
    if public_compressed(secret)? != pok_key(role, ctx)? {
        return Err(err!(Crypto, "secret does not match the proven key"));
    }
    bip340_sign(secret, &pok_message(role, ctx)?, aux_rand)
}

/// Verifies a counterparty proof (Section 8.6).
pub fn pok_verify(role: u8, ctx: &[u8; POK_CTX_LEN], sig: &[u8; 64]) -> Result<()> {
    let key = pok_key(role, ctx)?;
    point_from_compressed(&key)?;
    let msg = pok_message(role, ctx)?;
    if !bip340_verify(key[1..].try_into().expect("32"), &msg, sig) {
        return Err(err!(Crypto, "secp256k1 proof of knowledge does not verify"));
    }
    Ok(())
}

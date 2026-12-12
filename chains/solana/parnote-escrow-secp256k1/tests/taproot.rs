// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pure-Rust Taproot Key-Handover check (`ESCROW_SECP256K1.md` Section 8) of
//! every swap in `escrow_secp256k1_v2_vectors.json`, recomputed with `k256`
//! (independently of the Python generator): BIP327 `KeyAgg([U_a, U_b])`, the
//! Tapleaf with the minimal 4-byte or 5-byte `CScriptNum`, the BIP341 tweak, the
//! P2TR output key, the full key `d_Q` from both revealed shares, and a BIP340
//! signature (verified, and byte-identical to the vector with `aux_rand = 0`).

mod common;

use common::*;
use k256::elliptic_curve::point::AffineCoordinates;
use k256::{
    ProjectivePoint, Scalar,
    schnorr::{Signature, SigningKey, VerifyingKey},
};
use parnote_cpi::hash::sha256v;
use parnote_escrow_secp256k1::{
    curve::{SyscallSecp, mul_base_eq},
    terms::SwapTerms,
};

fn tagged(tag: &str, msg: &[&[u8]]) -> [u8; 32] {
    let t = sha256v(&[tag.as_bytes()]);
    let mut parts: Vec<&[u8]> = vec![&t, &t];
    parts.extend_from_slice(msg);
    sha256v(&parts)
}

/// Minimal BIP-342 `CScriptNum` push of `t` in `[500_000_000, u32::MAX]`.
fn cscriptnum_push(t: i64) -> Vec<u8> {
    assert!((500_000_000..=u32::MAX as i64).contains(&t));
    let le = (t as u32).to_le_bytes();
    if t >= 0x8000_0000 {
        let mut v = vec![0x05];
        v.extend_from_slice(&le);
        v.push(0x00);
        v
    } else {
        let mut v = vec![0x04];
        v.extend_from_slice(&le);
        v
    }
}

#[test]
fn cscriptnum_vectors() {
    let v = vectors();
    for c in v["cscriptnum"].as_array().unwrap() {
        let t = c["t"].as_i64().unwrap();
        let push = cscriptnum_push(t);
        assert_eq!(to_hex(&push), c["push_hex"].as_str().unwrap(), "t = {t}");
        assert_eq!(push.len() as u64 - 1, c["len"].as_u64().unwrap());
        // The top pushed byte never has bit 7 set: never a negative locktime.
        assert_eq!(push.last().unwrap() & 0x80, 0);
    }
}

#[test]
fn key_handover_vectors() {
    let v = vectors();
    for s in v["swaps"].as_array().unwrap() {
        let name = s["name"].as_str().unwrap();
        let k = &s["key_handover"];
        let terms_bytes: [u8; 312] = hex(s["terms_hex"].as_str().unwrap()).try_into().unwrap();
        let t = SwapTerms::parse(&terms_bytes);
        let (u_a, u_b) = (red(&h32(&k["u_a_hex"])), red(&h32(&k["u_b_hex"])));
        // The revealed shares open the stored keys (the on-chain claim/refund check).
        assert_eq!(point(&u_a).0, t.u_a, "{name}");
        assert_eq!(point(&u_b).0, t.u_b, "{name}");
        assert!(mul_base_eq(&SyscallSecp, &sbytes(&u_a), &t.u_a));
        assert!(mul_base_eq(&SyscallSecp, &sbytes(&u_b), &t.u_b));
        // BIP327 KeyAgg([U_a, U_b]).
        let l = tagged("KeyAgg list", &[&t.u_a, &t.u_b]);
        assert_eq!(to_hex(&l), k["keyagg_list_hash_hex"].as_str().unwrap());
        let second = if t.u_b != t.u_a { t.u_b } else { [0u8; 33] };
        let coeff =
            |pk: &[u8; 33]| if *pk == second { Scalar::ONE } else { red(&tagged("KeyAgg coefficient", &[&l, pk])) };
        let (a1, a2) = (coeff(&t.u_a), coeff(&t.u_b));
        assert_eq!(to_hex(&sbytes(&a1)), k["keyagg_coeff_a_hex"].as_str().unwrap());
        assert_eq!(to_hex(&sbytes(&a2)), k["keyagg_coeff_b_hex"].as_str().unwrap());
        let q = (ProjectivePoint::from(decompress(&t.u_a)) * a1 + ProjectivePoint::from(decompress(&t.u_b)) * a2)
            .to_affine();
        assert_eq!(to_hex(&xonly(&q)), k["internal_key_xonly_hex"].as_str().unwrap(), "{name}");
        assert_eq!(y_odd(&q), k["internal_key_y_odd"].as_bool().unwrap());
        // Tapleaf: <terms_hash> OP_DROP <CScriptNum(t)> OP_CLTV OP_DROP <bob_refund_xonly> OP_CHECKSIG.
        let th = h32(&s["terms_hash_hex"]);
        let mut script = vec![0x20];
        script.extend_from_slice(&th);
        script.push(0x75);
        script.extend(cscriptnum_push(t.t_target_refund));
        script.extend_from_slice(&[0xb1, 0x75, 0x20]);
        script.extend_from_slice(&t.bob_refund_xonly);
        script.push(0xac);
        assert_eq!(to_hex(&script), k["tapleaf_script_hex"].as_str().unwrap(), "{name}");
        let leaf = tagged("TapLeaf", &[&[0xc0, script.len() as u8], &script]);
        assert_eq!(to_hex(&leaf), k["tapleaf_hash_hex"].as_str().unwrap());
        // BIP341 tweak and output key.
        let tweak = red(&tagged("TapTweak", &[&xonly(&q), &leaf]));
        assert_eq!(to_hex(&sbytes(&tweak)), k["taptweak_hex"].as_str().unwrap());
        let p_even = decompress(&{
            let mut c = [0x02u8; 33];
            c[1..].copy_from_slice(&xonly(&q));
            c
        });
        let out = (ProjectivePoint::from(p_even) + ProjectivePoint::GENERATOR * tweak).to_affine();
        assert_eq!(to_hex(&xonly(&out)), k["output_key_xonly_hex"].as_str().unwrap(), "{name}");
        assert_eq!(format!("5120{}", to_hex(&xonly(&out))), k["script_pubkey_hex"].as_str().unwrap());
        // d_Q from both shares.
        let mut d = a1 * u_a + a2 * u_b;
        if y_odd(&q) {
            d = -d;
        }
        let d_q = d + tweak;
        assert_eq!(to_hex(&sbytes(&d_q)), k["d_q_hex"].as_str().unwrap(), "{name}");
        assert_eq!(xonly(&(ProjectivePoint::GENERATOR * d_q).to_affine()), xonly(&out));
        // BIP340 key-path signature.
        let msg = hex(k["sighash_msg_hex"].as_str().unwrap());
        let sk = SigningKey::from_bytes(&d_q.to_bytes()).unwrap();
        assert_eq!(sk.verifying_key().to_bytes().as_slice(), xonly(&out));
        let sig = sk.sign_raw(&msg, &[0u8; 32]).unwrap();
        assert_eq!(to_hex(&sig.to_bytes()), k["bip340_sig_hex"].as_str().unwrap(), "{name}");
        let vk = VerifyingKey::from_bytes(&out.x()).unwrap();
        let vsig = Signature::try_from(hex(k["bip340_sig_hex"].as_str().unwrap()).as_slice()).unwrap();
        vk.verify_raw(&msg, &vsig).expect("BIP340 verify");
        println!("{name}: Key-Handover OK (CScriptNum {} bytes)", cscriptnum_push(t.t_target_refund).len() - 1);
    }
}

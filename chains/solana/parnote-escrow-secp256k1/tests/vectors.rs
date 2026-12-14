// SPDX-License-Identifier: MIT OR Apache-2.0
//! `spec/vectors/escrow_secp256k1_v2_vectors.json` (independent Python
//! provenance) against this crate: constants, `mul_base_eq` (sig_s, low-S,
//! v, recovered key, Round-3 carry flag), negatives, general `mul_mod_n`
//! including the 257th-bit carry, asset tags, terms encoding, `terms_hash`,
//! PDAs, and the opening plan at 0, 5 and 200 bps.

mod common;

use common::*;
use parnote_escrow_secp256k1::{
    constants::*,
    curve::*,
    state::{Status, asset_tag_is_valid, validate_open},
    terms::{SwapTerms, terms_hash},
};
use pinocchio::Address;

fn round3_carry(a: &[u8; 32], b: &[u8; 32]) -> u64 {
    let p0 = mul_wide(&limbs_from_be(a), &limbs_from_be(b));
    let (p1, o1) = fold_round1(&p0);
    let (p2, o2) = fold_round2(&p1);
    let (_, carry, o3) = fold_round3(&p2);
    assert_eq!((o1, o2, o3), (0, 0, 0));
    carry
}

#[test]
fn constants_match() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(c["N_hex"].as_str().unwrap(), to_hex(&N_BE));
    assert_eq!(c["HALF_N_hex"].as_str().unwrap(), to_hex(&HALF_N_BE));
    assert_eq!(c["P_hex"].as_str().unwrap(), to_hex(&P_BE));
    assert_eq!(c["G_X_hex"].as_str().unwrap(), to_hex(&G_X_BE));
    assert_eq!(c["C_hex"].as_str().unwrap(), to_hex(&be_from_limbs(&[C_LIMBS[0], C_LIMBS[1], C_LIMBS[2], 0])));
    assert_eq!(c["TERMS_TAG"].as_str().unwrap().as_bytes(), TERMS_TAG);
    assert_eq!(c["ESCROW_STATE_SEED"].as_str().unwrap().as_bytes(), ESCROW_STATE_SEED);
    assert_eq!(c["ESCROW_VAULT_SEED"].as_str().unwrap().as_bytes(), ESCROW_VAULT_SEED);
    assert_eq!(c["SWAP_TERMS_LEN"], SWAP_TERMS_LEN);
    assert_eq!(c["ESCROW_STATE_FULL_LEN"], ESCROW_STATE_FULL_LEN);
    assert_eq!(c["ESCROW_STATE_SETTLED_LEN"], ESCROW_STATE_SETTLED_LEN);
    assert_eq!(c["MAX_IX_ACCOUNTS"], MAX_IX_ACCOUNTS);
    assert_eq!(c["ENTRYPOINT_MAX_ACCOUNTS"], MAX_IX_ACCOUNTS + 1);
    let ix: Vec<usize> = c["IX_ACCOUNTS"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as usize).collect();
    assert_eq!(ix, IX_ACCOUNTS);
    assert_eq!(c["MIN_CLAIM_WINDOW_S"], MIN_CLAIM_WINDOW_S);
    assert_eq!(c["MIN_TARGET_REFUND_GAP_S"], MIN_TARGET_REFUND_GAP_S);
    assert_eq!(c["SECRETLESS_REFUND_MARGIN_S"], SECRETLESS_REFUND_MARGIN_S);
    assert_eq!(c["RETENTION_S"], RETENTION_S);
    assert_eq!(c["STATE_VERSION"], STATE_VERSION);
    // The 48 h off-chain policy default is strictly above the 24 h on-chain floor.
    assert!(c["SDK_TARGET_REFUND_GAP_POLICY_S"].as_i64().unwrap() > MIN_TARGET_REFUND_GAP_S);
    // v2.3 layouts: `integrator_id` takes the first 4 formerly reserved bytes
    // (full 408..412, settled 296..300); the rest stays zero-checked reserved.
    let n = |k: &str| c[k].as_u64().unwrap() as usize;
    use parnote_escrow_secp256k1::{layout, terms::offsets};
    assert_eq!(offsets::INTEGRATOR_ID, n("SWAP_TERMS_INTEGRATOR_ID_OFFSET"));
    assert_eq!(n("SWAP_TERMS_INTEGRATOR_ID_OFFSET") + 4, SWAP_TERMS_LEN);
    assert_eq!(layout::full::INTEGRATOR_ID, n("ESCROW_STATE_FULL_INTEGRATOR_ID_OFFSET"));
    assert_eq!(layout::settled::INTEGRATOR_ID, n("ESCROW_STATE_SETTLED_INTEGRATOR_ID_OFFSET"));
    assert_eq!(layout::full::RESERVED, n("ESCROW_STATE_FULL_RESERVED_OFFSET"));
    assert_eq!(layout::full::INTEGRATOR_ID + 4, layout::full::RESERVED);
    assert_eq!(n("ESCROW_STATE_FULL_RESERVED_OFFSET") + n("ESCROW_STATE_FULL_RESERVED_LEN"), ESCROW_STATE_FULL_LEN);
    assert_eq!(layout::settled::RESERVED, n("ESCROW_STATE_SETTLED_RESERVED_OFFSET"));
    assert_eq!(layout::settled::INTEGRATOR_ID + 4, layout::settled::RESERVED);
    assert_eq!(
        n("ESCROW_STATE_SETTLED_RESERVED_OFFSET") + n("ESCROW_STATE_SETTLED_RESERVED_LEN"),
        ESCROW_STATE_SETTLED_LEN
    );
    for (name, code) in c["status"].as_object().unwrap() {
        let s = Status::from_u8(code.as_u64().unwrap() as u8).unwrap();
        assert_eq!(format!("{s:?}"), *name);
    }
}

#[test]
fn mul_base_eq_vectors() {
    let v = vectors();
    let mut seen = [[false; 2]; 2];
    for m in v["mul_base_eq"].as_array().unwrap() {
        let name = m["name"].as_str().unwrap();
        let u = h32(&m["u_hex"]);
        let big = h33(&m["U_compressed_hex"]);
        let sig_s = sig_s_for(&u).unwrap();
        assert_eq!(to_hex(&sig_s), m["sig_s_hex"].as_str().unwrap(), "{name}");
        assert_eq!(round3_carry(&u, &G_X_BE), m["round3_carry"].as_u64().unwrap(), "{name}");
        let (call_s, vv) = low_s(&sig_s);
        assert_eq!(to_hex(&call_s), m["call_s_hex"].as_str().unwrap(), "{name}");
        assert_eq!(vv as u64, m["v"].as_u64().unwrap(), "{name}");
        let sig = recover_signature(&call_s);
        assert_eq!(to_hex(&sig), m["recover_sig_hex"].as_str().unwrap());
        let q = SyscallSecp.recover_zero_hash(vv, &sig).expect(name);
        assert_eq!(to_hex(&q), m["recovered_uncompressed_hex"].as_str().unwrap(), "{name}");
        assert!(mul_base_eq(&SyscallSecp, &u, &big), "{name}");
        assert_eq!(point(&red(&u)).0, big, "{name}");
        seen[vv as usize][m["y_odd"].as_bool().unwrap() as usize] = true;
    }
    assert!(seen.iter().flatten().all(|&b| b), "v = 0/1 x odd/even y coverage");
    for n in v["mul_base_eq_negative"].as_array().unwrap() {
        let u = h32(&n["u_hex"]);
        let big = n["U_compressed_hex"].as_str().map_or(point(&red(&G_X_BE)).0, |s| hex(s).try_into().unwrap());
        assert!(!mul_base_eq(&SyscallSecp, &u, &big), "{}", n["name"]);
    }
}

#[test]
fn mul_mod_n_vectors_including_the_round3_carry() {
    let v = vectors();
    let mut carries = 0;
    for g in v["mul_mod_n"].as_array().unwrap() {
        let (a, b) = (h32(&g["a_hex"]), h32(&g["b_hex"]));
        let r = be_from_limbs(&mul_mod_n(&limbs_from_be(&a), &limbs_from_be(&b)).unwrap());
        assert_eq!(to_hex(&r), g["r_hex"].as_str().unwrap(), "{}", g["name"]);
        assert_eq!(round3_carry(&a, &b), g["round3_carry"].as_u64().unwrap(), "{}", g["name"]);
        if let Some(wrong) = g["truncated_wrong_r_hex"].as_str() {
            // Dropping bit 256 before the conditional subtraction gives exactly this wrong value.
            let p0 = mul_wide(&limbs_from_be(&a), &limbs_from_be(&b));
            let (lo, carry, _) = fold_round3(&fold_round2(&fold_round1(&p0).0).0);
            assert_eq!(carry, 1);
            assert_eq!(to_hex(&be_from_limbs(&reduce_once(&lo, 0))), wrong);
            assert_ne!(wrong, g["r_hex"].as_str().unwrap());
            carries += 1;
        }
    }
    assert_eq!(carries, 4);
}

#[test]
fn asset_tags() {
    let v = vectors();
    for t in v["asset_chain_tag"].as_array().unwrap() {
        let s = t["tag"].as_str().unwrap();
        let mut tag = [0u8; 16];
        tag[..s.len()].copy_from_slice(s.as_bytes());
        assert_eq!(asset_tag_is_valid(&tag), t["valid"].as_bool().unwrap(), "{s:?}");
    }
    // Non-zero byte after the terminator, and a non-printable byte.
    let mut tag = *b"bitcoin:BTC\0\0\0\0\0";
    tag[13] = b'x';
    assert!(!asset_tag_is_valid(&tag));
    let mut tag = *b"bitcoin:BTC\0\0\0\0\0";
    tag[2] = 0x7f;
    assert!(!asset_tag_is_valid(&tag));
}

#[test]
fn swaps_terms_hash_pdas_and_plan() {
    let v = vectors();
    for s in v["swaps"].as_array().unwrap() {
        let name = s["name"].as_str().unwrap();
        let program_id = Address::new_from_array(h32(&s["program_id_hex"]));
        let bytes: [u8; SWAP_TERMS_LEN] = hex(s["terms_hex"].as_str().unwrap()).try_into().unwrap();
        let t = SwapTerms::parse(&bytes);
        assert_eq!(t.encode(), bytes, "{name}: encode(parse(x)) == x");
        assert_eq!(t.integrator_id as u64, s["integrator_id"].as_u64().unwrap(), "{name}: integrator_id");
        assert_eq!(&bytes[312..], &t.integrator_id.to_le_bytes(), "{name}: integrator_id at 312");
        let th = terms_hash(program_id.as_array(), &bytes);
        assert_eq!(to_hex(&th), s["terms_hash_hex"].as_str().unwrap(), "{name}");
        let (st, sb) = Address::find_program_address(&[ESCROW_STATE_SEED, &th], &program_id);
        let (vt, vb) = Address::find_program_address(&[ESCROW_VAULT_SEED, &th], &program_id);
        assert_eq!(to_hex(st.as_ref()), s["state_pda_hex"].as_str().unwrap());
        assert_eq!(to_hex(vt.as_ref()), s["vault_pda_hex"].as_str().unwrap());
        assert_eq!((sb as u64, vb as u64), (s["state_bump"].as_u64().unwrap(), s["vault_bump"].as_u64().unwrap()));
        for bps in [0u16, 5, 200] {
            let plan = validate_open(&t, t.t0 - 1, bps, 890_880).unwrap_or_else(|e| panic!("{name} {bps}: {e:?}"));
            assert_eq!(plan.deployer_fee, s["deployer_fee"][bps.to_string()].as_u64().unwrap());
            assert_eq!(plan.vault_required, s["vault_required"][bps.to_string()].as_u64().unwrap());
        }
        // The window guard is strict at open time: open_ts < t0.
        assert!(validate_open(&t, t.t0, 0, 890_880).is_err());
    }
}

#[test]
fn reserved_layout_and_claim_has_no_restart_gate() {
    use parnote_escrow_secp256k1::{
        error::SecpEscrowError,
        layout::{self, full},
        state::{EscrowState, SettleChecks, SettleRoute},
    };
    // Bytes `412..448` of the 448-byte full layout are zero-checked reserved
    // bytes (v2.3 layout, `STATE_VERSION = 1`): no `ready_slot` field;
    // `integrator_id` takes `408..412`.
    assert_eq!(full::RESERVED, 412);
    assert_eq!(full::FIELDS.last(), Some(&("_reserved", 412, 36)));
    assert_eq!(full::FIELDS[full::FIELDS.len() - 2], ("integrator_id", 408, 4));
    let v = vectors();
    let s0 = &v["swaps"][0];
    let bytes: [u8; SWAP_TERMS_LEN] = hex(s0["terms_hex"].as_str().unwrap()).try_into().unwrap();
    let t = SwapTerms::parse(&bytes);
    let plan = validate_open(&t, t.t0 - 1, 5, 890_880).unwrap();
    let mut e = EscrowState::new_unfunded(&t, &h32(&s0["terms_hash_hex"]), 255, 254, &plan);
    e.mark_open();
    e.set_ready(t.t0 + 1, 890_880, 890_880, false).unwrap();
    let mut raw = [0u8; ESCROW_STATE_FULL_LEN];
    assert!(layout::encode_full(&e, &mut raw));
    assert_eq!(&raw[408..412], &t.integrator_id.to_le_bytes());
    assert_eq!(&raw[412..448], &[0u8; 36]);
    assert_eq!(layout::decode_full(&raw), Some(e));
    // Every integrator_id byte value decodes (opaque field, no validation).
    for k in 408usize..412 {
        for b in [0u8, 1, 0x80, 0xff] {
            let mut any = raw;
            any[k] = b;
            assert!(layout::decode_full(&any).is_some(), "integrator_id byte {k} = {b}");
        }
    }
    // A non-zero byte anywhere in `_reserved` (412..448) is rejected.
    for k in [412usize, 415, 416, 447] {
        let mut bad = raw;
        bad[k] = 1;
        assert!(layout::decode_full(&bad).is_none(), "reserved byte {k}");
    }
    // `claim` has no cluster-restart gate: a wrong secret is rejected and
    // leaves the state untouched, then the right secret claims at any time
    // strictly before `t_claim_deadline` (the re-claim after a rolled-back
    // unfinalized `claim` is always possible).
    let u_b = h32(&s0["key_handover"]["u_b_hex"]);
    let before = e;
    assert_eq!(e.claim(&SyscallSecp, t.t0 + 2, &[1u8; 32]), Err(SecpEscrowError::ScalarMismatch));
    assert_eq!(e, before);
    assert_eq!(e.claim(&SyscallSecp, e.t_claim_deadline, &u_b), Err(SecpEscrowError::WindowClosed));
    e.claim(&SyscallSecp, e.t_claim_deadline - 1, &u_b).unwrap();
    assert_eq!(e.status, Status::Claimed);
    // Vault CPI aliasing invariant: `destination == winner_auth` and `fee_payer == winner_auth`
    // are permitted (aliasing is rejected strictly against `escrow_state` and `escrow_vault`).
    let checks = SettleChecks {
        fee_payer_is_escrow_pda: false,
        deployer_fee_recipient_is_escrow_pda: false,
        deployer_fee_recipient_writable: true,
        deployer_fee_recipient_unpayable: false,
        route: SettleRoute::Public { destination_is_escrow_pda: false, destination_system_owned: true },
    };
    assert_eq!(e.settle_check(&checks), Ok(t.payout_amount));
    // `deployer_fee_recipient` aliasing `escrow_vault` or `escrow_state` is
    // rejected with `ForbiddenAlias`, payable or not, writable or not, on both routes.
    for unpayable in [false, true] {
        for writable in [false, true] {
            for route in [
                checks.route,
                SettleRoute::ToPool {
                    has_adapter_data_hash: false,
                    pool_fee_recipient_is_escrow_pda: false,
                    public_in: t.payout_amount,
                    public_out: 0,
                },
            ] {
                let bad = SettleChecks {
                    deployer_fee_recipient_is_escrow_pda: true,
                    deployer_fee_recipient_writable: writable,
                    deployer_fee_recipient_unpayable: unpayable,
                    route,
                    ..checks
                };
                assert_eq!(e.settle_check(&bad), Err(SecpEscrowError::ForbiddenAlias));
            }
        }
    }
}

/// `integrator_id` is opaque: every `u32` opens a swap, it is bound in
/// `terms_hash` (a different value is a different swap and different PDAs),
/// it is stored at offset 408 of the full layout and offset 296 of the
/// settled layout, and the shrink keeps it.
#[test]
fn integrator_id_is_opaque_bound_and_stored() {
    use parnote_escrow_secp256k1::{
        layout::{self, full, settled},
        state::EscrowState,
        terms::offsets,
    };
    let v = vectors();
    let s0 = &v["swaps"][0];
    let program_id = h32(&s0["program_id_hex"]);
    let bytes: [u8; SWAP_TERMS_LEN] = hex(s0["terms_hex"].as_str().unwrap()).try_into().unwrap();
    let base = SwapTerms::parse(&bytes);
    assert_eq!(base.integrator_id, 0, "swap 0 has no integrator");
    let mut hashes = std::collections::BTreeSet::new();
    for id in [0u32, 1, 0x0001_e240, 0x8000_0000, u32::MAX] {
        let t = SwapTerms { integrator_id: id, ..base };
        let tb = t.encode();
        assert_eq!(&tb[offsets::INTEGRATOR_ID..], &id.to_le_bytes());
        assert_eq!(&tb[..offsets::INTEGRATOR_ID], &bytes[..offsets::INTEGRATOR_ID]);
        let th = terms_hash(&program_id, &tb);
        assert!(hashes.insert(th), "integrator_id {id} must change terms_hash");

        let plan = validate_open(&t, t.t0 - 1, 5, 890_880).expect("every integrator_id is valid");
        let mut e = EscrowState::new_unfunded(&t, &th, 255, 254, &plan);
        assert_eq!(e.integrator_id, id);
        let mut raw = [0u8; ESCROW_STATE_FULL_LEN];
        assert!(layout::encode_full(&e, &mut raw));
        assert_eq!(&raw[full::INTEGRATOR_ID..full::RESERVED], &id.to_le_bytes());
        assert_eq!(layout::decode_full(&raw).map(|d| d.integrator_id), Some(id));

        e.mark_open();
        e.cancel_mutual().unwrap();
        e.mark_settled(t.t0 + 10);
        let st = e.settled_state();
        assert_eq!(st.integrator_id, id);
        let mut sd = [0u8; ESCROW_STATE_SETTLED_LEN];
        assert!(layout::encode_settled(&st, &mut sd));
        assert_eq!(&sd[settled::INTEGRATOR_ID..settled::RESERVED], &id.to_le_bytes());
        assert_eq!(&sd[settled::RESERVED..], &[0u8; 12]);
        assert_eq!(layout::decode_settled(&sd), Some(st));
    }
}

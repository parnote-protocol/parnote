// SPDX-License-Identifier: MIT OR Apache-2.0
//! `escrow_secp256k1` adapter parity with the independent Python vectors:
//! `spec/vectors/escrow_secp256k1_v2_vectors.json` (codecs, PDAs, Key Handover)
//! and `spec/vectors/escrow_secp256k1_recovery_v1.json` (Section 8.2 to 8.7
//! seed-only recovery, PoK, addresses, lock and sweep transactions).

use parnote_sdk_core::{
    adapters::escrow_secp256k1::{
        self as secp, NETWORKS,
        bech32::{Destination, decode_segwit, encode_segwit},
        btc::{self, Transaction},
        curve,
        derive::{self, SecpKeyContext},
        ix::{self, IX_ACCOUNTS, SecpDeployment, SecpIxKind, SettleContext},
        recovery::{RecoveryAction, recover},
        rules::Party,
        state::{EscrowStateFull, EscrowStateSecp, EscrowStateSettled, Status},
        terms::{SecpAssetTag, SwapTermsSecp256k1, deployer_fee},
    },
    hex,
    keys::WalletRoot,
    solana::pubkey::{Pubkey, well_known::SYSTEM_PROGRAM},
};
use serde_json::Value;

fn load(name: &str) -> Value {
    let p = format!("{}/../../spec/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {p}: {e}"))).unwrap()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("missing {k}"))
}
fn h(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(s(v, k)).unwrap()
}
fn h32(v: &Value, k: &str) -> [u8; 32] {
    h(v, k).try_into().unwrap()
}
fn h33(v: &Value, k: &str) -> [u8; 33] {
    h(v, k).try_into().unwrap()
}
fn n(v: &Value, k: &str) -> u64 {
    v[k].as_u64().unwrap_or_else(|| panic!("missing {k}"))
}

const RENT_MIN_0: u64 = 890_880;

#[test]
fn v2_vectors_terms_pdas_and_key_handover() {
    let d = load("escrow_secp256k1_v2_vectors.json");
    let c = &d["constants"];
    assert_eq!(n(c, "SWAP_TERMS_LEN") as usize, secp::terms::SWAP_TERMS_LEN);
    assert_eq!(n(c, "ESCROW_STATE_FULL_LEN") as usize, secp::state::ESCROW_STATE_FULL_LEN);
    assert_eq!(n(c, "ESCROW_STATE_SETTLED_LEN") as usize, secp::state::ESCROW_STATE_SETTLED_LEN);
    assert_eq!(n(c, "SWAP_TERMS_INTEGRATOR_ID_OFFSET") as usize, secp::terms::SWAP_TERMS_INTEGRATOR_ID_OFFSET);
    assert_eq!(n(c, "ESCROW_STATE_FULL_INTEGRATOR_ID_OFFSET") as usize, secp::state::FULL_INTEGRATOR_ID_OFFSET);
    assert_eq!(n(c, "ESCROW_STATE_SETTLED_INTEGRATOR_ID_OFFSET") as usize, secp::state::SETTLED_INTEGRATOR_ID_OFFSET);
    assert_eq!(n(c, "ESCROW_STATE_FULL_RESERVED_OFFSET") as usize, secp::state::FULL_RESERVED_OFFSET);
    assert_eq!(n(c, "ESCROW_STATE_SETTLED_RESERVED_OFFSET") as usize, secp::state::SETTLED_RESERVED_OFFSET);
    assert_eq!(
        n(c, "ESCROW_STATE_FULL_RESERVED_LEN") as usize,
        secp::state::ESCROW_STATE_FULL_LEN - secp::state::FULL_RESERVED_OFFSET
    );
    assert_eq!(
        n(c, "ESCROW_STATE_SETTLED_RESERVED_LEN") as usize,
        secp::state::ESCROW_STATE_SETTLED_LEN - secp::state::SETTLED_RESERVED_OFFSET
    );
    let ixa: Vec<usize> = c["IX_ACCOUNTS"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as usize).collect();
    assert_eq!(ixa, IX_ACCOUNTS);
    assert_eq!(n(c, "SDK_TARGET_REFUND_GAP_POLICY_S") as i64, secp::terms::SDK_TARGET_REFUND_GAP_POLICY_S);
    assert_eq!(s(c, "TERMS_TAG").as_bytes(), secp::terms::TERMS_TAG);
    for (k, v) in c["status"].as_object().unwrap() {
        let st = Status::from_u8(v.as_u64().unwrap() as u8).unwrap();
        assert_eq!(format!("{st:?}"), *k);
    }
    for m in d["mul_base_eq"].as_array().unwrap() {
        assert_eq!(curve::public_compressed(&h32(m, "u_hex")).unwrap(), h33(m, "U_compressed_hex"), "{}", s(m, "name"));
    }
    for m in d["mul_base_eq_negative"].as_array().unwrap() {
        let u = h32(m, "u_hex");
        match m.get("U_compressed_hex").and_then(|x| x.as_str()) {
            None => assert!(curve::public_compressed(&u).is_err(), "{}", s(m, "name")),
            Some(enc) => {
                let enc = hex::decode(enc).unwrap();
                let ok = <[u8; 33]>::try_from(enc.as_slice())
                    .ok()
                    .and_then(|e| curve::point_from_compressed(&e).ok().map(|_| e))
                    .is_some_and(|e| curve::public_compressed(&u).unwrap() == e);
                assert!(!ok, "{}", s(m, "name"));
            }
        }
    }
    for v in d["cscriptnum"].as_array().unwrap() {
        assert_eq!(hex::encode(&curve::cscriptnum_push(v["t"].as_i64().unwrap()).unwrap()), s(v, "push_hex"));
    }
    for v in d["asset_chain_tag"].as_array().unwrap() {
        assert_eq!(SecpAssetTag::new(s(v, "tag")).is_ok(), v["valid"].as_bool().unwrap(), "{}", s(v, "tag"));
    }
    for sw in d["swaps"].as_array().unwrap() {
        let name = s(sw, "name");
        let pid = Pubkey(h32(sw, "program_id_hex"));
        let tb = h(sw, "terms_hex");
        let t = SwapTermsSecp256k1::from_bytes(&tb).unwrap();
        assert_eq!(t.to_bytes().to_vec(), tb, "{name}: round trip");
        assert_eq!(u64::from(t.integrator_id), n(sw, "integrator_id"), "{name}: integrator_id");
        assert_eq!(hex::encode(&t.terms_hash(&pid)), s(sw, "terms_hash_hex"));
        let a = t.addresses(&pid);
        assert_eq!(
            (hex::encode(&a.state.0), a.state_bump as u64),
            (s(sw, "state_pda_hex").into(), n(sw, "state_bump"))
        );
        assert_eq!(
            (hex::encode(&a.vault.0), a.vault_bump as u64),
            (s(sw, "vault_pda_hex").into(), n(sw, "vault_bump"))
        );
        for bps in [0u16, 5, 200] {
            let fee = deployer_fee(t.payout_amount, bps).unwrap();
            assert_eq!(fee, n(&sw["deployer_fee"], &bps.to_string()));
            let plan = t.validate_open(t.t0 - 1, bps, RENT_MIN_0).unwrap();
            assert_eq!(plan.vault_required, n(&sw["vault_required"], &bps.to_string()), "{name}");
        }
        let k = &sw["key_handover"];
        let o = t.taproot(&pid).unwrap();
        assert_eq!(hex::encode(&curve::scalar_bytes(&o.key_agg.a1)), s(k, "keyagg_coeff_a_hex"));
        assert_eq!(hex::encode(&curve::scalar_bytes(&o.key_agg.a2)), s(k, "keyagg_coeff_b_hex"));
        assert_eq!(hex::encode(&o.internal_xonly()), s(k, "internal_key_xonly_hex"));
        assert_eq!(curve::y_odd(&o.key_agg.p), k["internal_key_y_odd"].as_bool().unwrap());
        assert_eq!(hex::encode(&o.leaf_script), s(k, "tapleaf_script_hex"));
        assert_eq!(hex::encode(&o.leaf_hash), s(k, "tapleaf_hash_hex"));
        assert_eq!(hex::encode(&curve::scalar_bytes(&o.tweak)), s(k, "taptweak_hex"));
        assert_eq!(hex::encode(&o.script_pubkey()), s(k, "script_pubkey_hex"), "{name}");
        let d_q = o.spend_key(&h32(k, "u_a_hex"), &h32(k, "u_b_hex")).unwrap();
        assert_eq!(hex::encode(&*d_q), s(k, "d_q_hex"));
        let msg = h32(k, "sighash_msg_hex");
        assert_eq!(hex::encode(&curve::bip340_sign(&d_q, &msg, &[0; 32]).unwrap()), s(k, "bip340_sig_hex"), "{name}");
        // Swapped shares never open the output.
        assert!(o.spend_key(&h32(k, "u_b_hex"), &h32(k, "u_a_hex")).is_err());
    }
}

#[test]
fn open_validation_matches_on_chain_order() {
    let d = load("escrow_secp256k1_v2_vectors.json");
    let base = SwapTermsSecp256k1::from_bytes(&h(&d["swaps"][0], "terms_hex")).unwrap();
    let at = base.t0 - 10;
    let err = |t: &SwapTermsSecp256k1, bps: u16| format!("{}", t.validate_open(at, bps, RENT_MIN_0).unwrap_err());
    assert!(err(&base, 201).contains("FeeBpsOutOfRange"));
    let mut t = base.clone();
    t.U_a[0] = 0x04;
    assert!(err(&t, 0).contains("BadPoint"));
    let mut t = base.clone();
    t.U_b[1..].copy_from_slice(&base.U_a[1..]);
    assert!(err(&t, 0).contains("RogueKey"));
    let mut t = base.clone();
    t.bob_refund_xonly.copy_from_slice(&base.U_a[1..]);
    assert!(err(&t, 0).contains("BadRefundKey"));
    for f in [
        |t: &mut SwapTermsSecp256k1| t.target_amount = 0,
        |t: &mut SwapTermsSecp256k1| t.target_min_conf = 0,
        |t: &mut SwapTermsSecp256k1| t.target_network_id = [0; 32],
    ] {
        let mut t = base.clone();
        f(&mut t);
        assert!(err(&t, 0).contains("BadTerms"));
    }
    let mut t = base.clone();
    t.t_target_refund = t.t_ready_deadline + t.claim_window as i64 + 86_399;
    assert!(err(&t, 0).contains("WindowGuard"));
    assert!(base.validate_open(base.t0, 0, RENT_MIN_0).is_err(), "open_ts < t0");
    let mut t = base.clone();
    t.payout_amount = RENT_MIN_0 - 1;
    assert!(err(&t, 0).contains("PayoutBelowRent"));
    let mut t = base.clone();
    t.claim_stipend = 1;
    assert!(err(&t, 0).contains("StipendBelowRent"));
    let mut b = base.to_bytes();
    b[180] = 1;
    assert!(SwapTermsSecp256k1::from_bytes(&b).is_err(), "_pad");
    assert!(SwapTermsSecp256k1::from_bytes(&b[..315]).is_err());
    assert!(SwapTermsSecp256k1::from_bytes(&b[..312]).is_err(), "the pre-integrator 312-byte encoding");
}

/// The opaque `integrator_id` (offset 312) round-trips through the 316-byte
/// encoding, is bound into `terms_hash` and the PDAs, and is decoded from both
/// `EscrowState` layouts (full offset 408, settled offset 296) for every value,
/// while the remaining reserved bytes stay strictly zero-checked.
#[test]
fn integrator_id_binds_terms_and_decodes_from_both_layouts() {
    let d = load("escrow_secp256k1_v2_vectors.json");
    let sw = d["swaps"].as_array().unwrap().iter().find(|sw| n(sw, "integrator_id") == 123_456).unwrap();
    let pid = Pubkey(h32(sw, "program_id_hex"));
    let t = SwapTermsSecp256k1::from_bytes(&h(sw, "terms_hex")).unwrap();
    assert_eq!(t.integrator_id, 123_456);
    let b = t.to_bytes();
    assert_eq!(b[312..316], 123_456u32.to_le_bytes());
    let a = t.addresses(&pid);
    for other in [0u32, 1, 0x8001_E240, u32::MAX] {
        let o = SwapTermsSecp256k1 { integrator_id: other, ..t.clone() };
        assert_eq!(SwapTermsSecp256k1::from_bytes(&o.to_bytes()).unwrap(), o);
        let oa = o.addresses(&pid);
        assert_ne!(oa.terms_hash, a.terms_hash, "integrator_id {other} changes terms_hash");
        assert!(oa.state != a.state && oa.vault != a.vault, "integrator_id {other} changes the PDAs");
    }
    // Layouts: the recovery vectors carry non-zero IDs in their full and settled hex.
    let r = load("escrow_secp256k1_recovery_v1.json");
    let mut nonzero = 0;
    for case in r["cases"].as_array().unwrap() {
        let id = SwapTermsSecp256k1::from_bytes(&h(case, "terms_hex")).unwrap().integrator_id;
        let fb = h(case, "escrow_state_full_after_outcome_hex");
        let sb = h(case, "escrow_state_settled_hex");
        assert_eq!(fb[408..412], id.to_le_bytes());
        assert_eq!(sb[296..300], id.to_le_bytes());
        assert_eq!(EscrowStateSecp::decode_strict(&fb).unwrap().integrator_id(), id);
        assert_eq!(EscrowStateSecp::decode_strict(&sb).unwrap().integrator_id(), id);
        nonzero += usize::from(id != 0);
        // Every integrator_id value decodes; the reserved tail stays zero-checked.
        for any in [0u32, 1, 0x8000_0000, u32::MAX] {
            let mut f = fb.clone();
            f[408..412].copy_from_slice(&any.to_le_bytes());
            assert_eq!(EscrowStateFull::decode_strict(&f).unwrap().integrator_id, any);
            let mut s2 = sb.clone();
            s2[296..300].copy_from_slice(&any.to_le_bytes());
            assert_eq!(EscrowStateSettled::decode_strict(&s2).unwrap().integrator_id, any);
        }
        for at in [412usize, 447] {
            let mut f = fb.clone();
            f[at] = 1;
            assert!(EscrowStateFull::decode_strict(&f).is_err(), "full reserved byte {at}");
        }
        for at in [300usize, 311] {
            let mut x = sb.clone();
            x[at] = 1;
            assert!(EscrowStateSettled::decode_strict(&x).is_err(), "settled reserved byte {at}");
        }
    }
    assert!(nonzero >= 2, "the recovery vectors exercise non-zero integrator IDs");
}

fn sdk_terms_for(case: &Value) -> (Pubkey, SwapTermsSecp256k1) {
    (Pubkey(h32(case, "program_id_hex")), SwapTermsSecp256k1::from_bytes(&h(case, "terms_hex")).unwrap())
}

#[test]
fn recovery_vectors_derivation_pok_layouts_and_sweeps() {
    let d = load("escrow_secp256k1_recovery_v1.json");
    let c0 = &d["constants"];
    assert_eq!(s(c0, "ADAPTER_ID"), secp::ADAPTER_ID);
    assert_eq!(s(c0, "SECP_KEY_TAG").as_bytes(), derive::SECP_KEY_TAG);
    assert_eq!(s(c0, "SECP_POK_TAG"), curve::SECP_POK_TAG);
    assert_eq!(n(c0, "SEQUENCE_KEY_PATH") as u32, btc::SEQUENCE_KEY_PATH);
    assert_eq!(n(c0, "SEQUENCE_SCRIPT_PATH") as u32, btc::SEQUENCE_SCRIPT_PATH);
    assert_eq!(n(c0, "SDK_MTP_FUTURE_MARGIN_S") as i64, secp::rules::SDK_MTP_FUTURE_MARGIN_S);
    for row in d["networks"].as_array().unwrap() {
        let net = secp::network_for(s(row, "asset_chain_tag"), &h32(row, "target_network_id_hex")).unwrap();
        assert_eq!(
            (net.network, net.hrp, net.enabled),
            (s(row, "network"), s(row, "hrp"), row["enabled_in_sdk"].as_bool().unwrap())
        );
    }
    assert_eq!(d["networks"].as_array().unwrap().len(), NETWORKS.len());
    for v in d["segwit_address_negative"].as_array().unwrap() {
        assert!(decode_segwit(s(v, "hrp"), s(v, "address")).is_err(), "{}", s(v, "reason"));
    }
    for v in d["segwit_address_positive"].as_array().unwrap() {
        assert_eq!(decode_segwit(s(v, "hrp"), s(v, "address")).unwrap(), (n(v, "version") as u8, h(v, "program_hex")));
    }
    for case in d["cases"].as_array().unwrap() {
        let name = s(case, "name");
        let (pid, t) = sdk_terms_for(case);
        let net = t.network().unwrap();
        assert_eq!((net.network, net.hrp), (s(case, "network"), s(case, "hrp")));
        let tag = t.asset_chain_tag.0;
        let ctx =
            SecpKeyContext { escrow_program_id: &pid, asset_chain_tag: &tag, target_network_id: &t.target_network_id };
        // Roots, seed_X, role 5 / 6 authorities and the three secrets.
        let mut seeds = vec![];
        for (party, salt, keys) in
            [("alice", t.alice_salt, vec!["u_a"]), ("bob", t.bob_salt, vec!["u_b", "bob_refund"])]
        {
            let p = &case[party];
            let root = WalletRoot::from_bytes(h(p, "root_hex").try_into().unwrap());
            let seed = root.swap_seed();
            assert_eq!(hex::encode(&seed.0), s(p, "seed_x_hex"), "{name}: seed_X");
            let idx = n(p, "auth_index") as u32;
            let auth = if party == "alice" {
                derive::alice_refund_auth(&root, idx)
            } else {
                derive::bob_claim_auth(&root, idx)
            };
            assert_eq!(hex::encode(&auth.to_bytes()), s(p, "auth_seed_hex"), "{name}: {party} SLIP-0010");
            assert_eq!(hex::encode(auth.verifying_key().as_bytes()), s(p, "auth_pubkey_hex"));
            let stored = if party == "alice" { t.alice_refund_auth } else { t.bob_claim_auth };
            assert_eq!(stored.0, *auth.verifying_key().as_bytes());
            for k in keys {
                let kv = &p[k];
                let label = s(kv, "label").as_bytes();
                assert_eq!(
                    hex::encode(&derive::derivation_context(&ctx, n(kv, "role") as u32, label, &salt)),
                    s(kv, "ctx_hex")
                );
                let ds = derive::derive_secret(&seed, &ctx, n(kv, "role") as u32, label, &salt).unwrap();
                assert_eq!(
                    (hex::encode(&*ds.secret), ds.ctr as u64),
                    (s(kv, "secret_hex").to_string(), n(kv, "ctr")),
                    "{name}: {k}"
                );
            }
            seeds.push(seed);
        }
        let alice = derive::alice_keys(&seeds[0], &ctx, &t.alice_salt).unwrap();
        let bob = derive::bob_keys(&seeds[1], &ctx, &t.bob_salt).unwrap();
        assert_eq!((alice.share_public, bob.share_public), (t.U_a, t.U_b));
        assert_eq!(bob.refund.as_ref().unwrap().0, t.bob_refund_xonly);
        // Policy: both parties accept the terms on enabled rows only.
        let policy = t.check_policy(&pid, t.t0 - 1_000, 0, RENT_MIN_0);
        assert_eq!(policy.is_ok(), net.enabled, "{name}: {policy:?}");
        // terms_hash, PDAs, Taproot output, addresses.
        assert_eq!(hex::encode(&t.terms_hash(&pid)), s(case, "terms_hash_hex"));
        let a = t.addresses(&pid);
        assert_eq!(
            (hex::encode(&a.state.0), a.state_bump as u64),
            (s(case, "state_pda_hex").into(), n(case, "state_bump"))
        );
        let tap = &case["taproot"];
        let o = t.taproot(&pid).unwrap();
        assert_eq!(hex::encode(&o.output_xonly()), s(tap, "output_key_xonly_hex"), "{name}");
        assert_eq!(curve::y_odd(&o.key_agg.p), tap["internal_key_y_odd"].as_bool().unwrap());
        assert_eq!(curve::y_odd(&o.q), tap["output_key_y_odd"].as_bool().unwrap());
        assert_eq!(hex::encode(&o.control_block()), s(tap, "control_block_hex"));
        assert_eq!(encode_segwit(net.hrp, 1, &o.output_xonly()).unwrap(), s(tap, "address"));
        assert_eq!(hex::encode(&*o.spend_key(&alice.share.secret, &bob.share.secret).unwrap()), s(tap, "d_q_hex"));
        // Negotiation proofs.
        let pc = t.pok_context(&pid);
        let pok = &case["pok"];
        assert_eq!(hex::encode(&pc), s(pok, "ctx_hex"));
        let sig_a = curve::pok_sign(&alice.share.secret, curve::POK_ROLE_ALICE, &pc, &[0; 32]).unwrap();
        assert_eq!(hex::encode(&sig_a), s(pok, "alice_sig_hex"));
        curve::pok_verify(curve::POK_ROLE_BOB, &pc, &h(pok, "bob_sig_hex").try_into().unwrap()).unwrap();
        assert!(curve::pok_verify(curve::POK_ROLE_ALICE, &pc, &h(pok, "bob_sig_hex").try_into().unwrap()).is_err());
        assert!(curve::pok_sign(&bob.share.secret, curve::POK_ROLE_ALICE, &pc, &[0; 32]).is_err(), "wrong key");
        // Layouts: the full layout after the outcome settles into exactly the settled vector.
        let full = EscrowStateFull::decode_strict(&h(case, "escrow_state_full_after_outcome_hex")).unwrap();
        assert_eq!(full.encode().to_vec(), h(case, "escrow_state_full_after_outcome_hex"));
        let settled_at = case["chain"]["settled_at"].as_i64().unwrap();
        let settled = EscrowStateSettled::from_full(&full, settled_at).unwrap();
        assert_eq!(settled.encode().to_vec(), h(case, "escrow_state_settled_hex"), "{name}: settled layout");
        assert_eq!(EscrowStateSettled::decode_strict(&h(case, "escrow_state_settled_hex")).unwrap(), settled);
        assert_eq!((full.integrator_id, settled.integrator_id), (t.integrator_id, t.integrator_id), "{name}");
        // Seed-only recovery from the settled record and from the full layout.
        let sweeper = if s(case, "sweeper") == "alice" { Party::Alice } else { Party::Bob };
        let (own_seed, other_seed) =
            if sweeper == Party::Alice { (&seeds[0], &seeds[1]) } else { (&seeds[1], &seeds[0]) };
        let sw = &case["sweep"];
        let lock = btc::check_lock_output(&h(case, "lock_tx_hex"), 0, &o, t.target_amount).unwrap();
        assert_eq!(btc::Transaction::parse(&h(case, "lock_tx_hex")).unwrap().txid_hex(), s(case, "lock_txid_hex"));
        let dest = Destination::from_address(net.hrp, s(sw, "destination_address")).unwrap();
        for layout in [EscrowStateSecp::Settled(settled.clone()), EscrowStateSecp::Full(full.clone())] {
            let plan = recover(own_seed, &pid, sweeper, &layout).unwrap();
            assert_eq!(plan.lock_address.as_deref(), Some(s(tap, "address")));
            match (&plan.action, s(sw, "path")) {
                (RecoveryAction::SweepKeyPath { d_q, deadline }, "key") => {
                    assert_eq!(hex::encode(&**d_q), s(sw, "signing_key_hex"));
                    assert_eq!(deadline.is_some(), sweeper == Party::Alice);
                }
                (RecoveryAction::SweepScriptPath { bob_refund_sk, t_target_refund }, "script") => {
                    assert_eq!(hex::encode(&**bob_refund_sk), s(sw, "signing_key_hex"));
                    assert_eq!(*t_target_refund, t.t_target_refund);
                }
                (a, p) => panic!("{name}: unexpected action {a:?} for {p}"),
            }
            let signed = plan.sweep(lock.clone(), dest, n(sw, "fee_rate_sat_per_vb"), &[0; 32]).unwrap();
            assert_eq!(hex::encode(&signed.raw), s(sw, "tx_hex"), "{name}: sweep bytes");
            assert_eq!(signed.txid_hex, s(sw, "txid_hex"));
            assert_eq!((signed.weight, signed.vsize, signed.fee), (n(sw, "weight"), n(sw, "vsize"), n(sw, "fee")));
            assert_eq!(hex::encode(&signed.sighash), s(sw, "sighash_hex"));
            assert_eq!(hex::encode(&signed.signature), s(sw, "sig_hex"));
            btc::verify_sweep(&signed.raw, &o, t.target_amount, t.t_target_refund).unwrap();
        }
        // Tampering is caught by the independent verifier.
        let mut bad = h(sw, "tx_hex");
        let at = bad.len() - 30;
        bad[at] ^= 1;
        assert!(btc::verify_sweep(&bad, &o, t.target_amount, t.t_target_refund).is_err());
        let tx = Transaction::parse(&h(sw, "tx_hex")).unwrap();
        assert_eq!(tx.serialize(true), h(sw, "tx_hex"));
        // The counterparty's seed cannot pass as the sweeper's.
        assert!(
            recover(other_seed, &pid, sweeper, &EscrowStateSecp::Full(full.clone())).is_err(),
            "{name}: full layout own-key check"
        );
        let wrong = recover(other_seed, &pid, sweeper, &EscrowStateSecp::Settled(settled.clone()));
        if let Ok(p) = wrong {
            assert!(p.sweep(lock.clone(), dest, 2, &[0; 32]).is_err(), "{name}: settled layout scriptPubKey check");
        }
        // The non-sweeper has no target-chain action on the settled record.
        let other = if sweeper == Party::Alice { Party::Bob } else { Party::Alice };
        let np = recover(other_seed, &pid, other, &EscrowStateSecp::Settled(settled.clone())).unwrap();
        assert!(np.output.is_none() && matches!(np.action, RecoveryAction::SettleSol { .. }), "{name}");
        // CLTV timing (Section 8.4).
        assert!(!btc::cltv_final_at(t.t_target_refund, t.t_target_refund));
        assert!(btc::cltv_final_at(t.t_target_refund + 1, t.t_target_refund));
        println!("{name}: SDK parity OK");
    }
}

#[test]
fn instruction_builders_match_the_account_matrix() {
    let d = load("escrow_secp256k1_recovery_v1.json");
    let (pid, t) = sdk_terms_for(&d["cases"][0]);
    let dep = SecpDeployment::new(pid, 0, SYSTEM_PROGRAM).unwrap();
    assert!(SecpDeployment::new(pid, 5, SYSTEM_PROGRAM).is_err());
    assert!(SecpDeployment::new(pid, 201, Pubkey([7; 32])).is_err());
    let a = t.addresses(&pid);
    let payer = Pubkey([9; 32]);
    let u = [1u8; 32];
    let ixs = vec![
        ix::open_swap_public(&dep, &payer, &t),
        ix::set_ready(&dep, &t, false),
        ix::claim(&dep, &a.state, &t.bob_claim_auth, &u).unwrap(),
        ix::refund(&dep, &a.state, &t.alice_refund_auth, &u).unwrap(),
        ix::cancel_mutual(&dep, &a.state, &t.alice_refund_auth, &t.bob_claim_auth),
        ix::settle_public(
            &dep,
            &a,
            &t.bob_claim_auth,
            &t.bob_claim_auth,
            &payer,
            &SettleContext { status: Status::Claimed, deployer_fee: 0, dfr_unpayable: false },
        )
        .unwrap(),
        ix::close_settled_state(&dep, &a.state, &t.alice_refund_auth, &t.bob_claim_auth, false),
        ix::create_swap(&dep, &payer, &t),
        ix::close_unfunded(&dep, &a, &t.alice_refund_auth),
    ];
    for i in &ixs {
        let disc = i.data[0] as usize;
        assert_eq!(i.accounts.len(), IX_ACCOUNTS[disc], "disc {disc:#x}");
        assert!(SecpIxKind::from_data(&i.data).is_some());
        assert_eq!(i.program_id, pid);
    }
    let sl = ix::refund_secretless(&dep, &a.state, &t.alice_refund_auth);
    assert_eq!((sl.data.clone(), SecpIxKind::from_data(&sl.data)), (vec![0x03], Some(SecpIxKind::RefundSecretless)));
    assert!(ix::claim(&dep, &a.state, &t.bob_claim_auth, &[0; 32]).is_err());
    assert!(ix::claim(&dep, &a.state, &t.bob_claim_auth, &curve::N_BE).is_err());
    assert!(
        ix::settle_public(
            &dep,
            &a,
            &t.alice_refund_auth,
            &a.vault,
            &payer,
            &SettleContext { status: Status::Refunded, deployer_fee: 0, dfr_unpayable: false }
        )
        .is_err(),
        "alias"
    );
    assert!(
        ix::settle_public(
            &dep,
            &a,
            &t.alice_refund_auth,
            &payer,
            &payer,
            &SettleContext { status: Status::Ready, deployer_fee: 0, dfr_unpayable: false }
        )
        .is_err(),
        "live"
    );
    // set_ready: state (w), vault (w), alice (s), bob (w iff stipend > 0 and payable), System.
    let sr = &ixs[1];
    assert!(
        sr.accounts[0].is_writable
            && sr.accounts[1].is_writable
            && sr.accounts[2].is_signer
            && !sr.accounts[3].is_writable
    );
    let mut ts = t.clone();
    ts.claim_stipend = RENT_MIN_0;
    assert!(ix::set_ready(&dep, &ts, false).accounts[3].is_writable);
    assert!(!ix::set_ready(&dep, &ts, true).accounts[3].is_writable);
    // deployer_fee_recipient is writable only when the fee is paid on Claimed.
    let dep5 = SecpDeployment::new(pid, 5, Pubkey([8; 32])).unwrap();
    let ctx = |status, fee, unpayable| SettleContext { status, deployer_fee: fee, dfr_unpayable: unpayable };
    for (c, w) in [
        (ctx(Status::Claimed, 10, false), true),
        (ctx(Status::Claimed, 10, true), false),
        (ctx(Status::Claimed, 0, false), false),
        (ctx(Status::Refunded, 10, false), false),
    ] {
        assert_eq!(
            ix::settle_public(&dep5, &a, &payer, &payer, &Pubkey([6; 32]), &c).unwrap().accounts[4].is_writable,
            w
        );
    }
}

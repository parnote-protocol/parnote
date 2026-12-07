// SPDX-License-Identifier: MIT OR Apache-2.0
//! `W-2` gate tests of the browser swap session bindings: the maker API
//! taker side (JCS and PoW against the `MAKER_API.md` Section 5.1 vector,
//! quote and init checks), the observed wallet that defers every
//! target-chain write to the Worker, and the Section 10.2 lock verdict
//! rebuilt from a browser wallet history and a daemon transaction.

use std::sync::{Arc, Mutex};

use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, edwards::CompressedEdwardsY, scalar::Scalar};
use parnote_ffi_common::{
    callbacks::{HostWalletCallback, HostWalletTwoPhaseCallback},
    types::{
        CommonLockCheckRequest, CommonLockVerdict, CommonOwnOutgoing, CommonSplitAddress, CommonSwapTerms,
        CommonSweepReceipt, CommonSweepRequest,
    },
};
use parnote_sdk_core::{
    crypto::ed25519::{h_s, keccak256},
    hex,
    keys::WalletRoot,
    solana::pubkey::Pubkey,
    swap::{negotiation::new_offer, wal::Role},
    wallet::{SplitAddress, cryptonote::write_varint},
};
use parnote_sdk_wasm::{
    negotiate::{self, QuoteRequest, TakerOffer},
    profile,
    swap::{Deferred, Learned, ObservedWallet, TargetView},
    zephyr_view,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------- JCS/PoW --

fn spec_vector_body() -> Value {
    json!({
        "asset": "zephyr:ZPH",
        "direction": "sol_to_zph",
        "include_oracle_memo": true,
        "opening": "open_swap_public",
        "payout_amount": "1000000000",
        "pow": { "nonce_hex": "0123456789abcdef0123456789abcdef", "solution_hex": "90f2010000000000" },
        "quote_id": "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0",
        "taker_auth_pubkey": "5bV6jUfhDHCQVA1WfKBUnXUsboJgoKgkzkKcxr3joew5",
        "taker_offer": {
            "salt_hex": "11111111111111111111111111111111",
            "spend_pub_hex": "2222222222222222222222222222222222222222222222222222222222222222",
            "view_pub_hex": "3333333333333333333333333333333333333333333333333333333333333333"
        },
        "target_amount": "49786400422025"
    })
}

#[test]
fn maker_request_hash_and_pow_digest_match_the_spec_vector() {
    let body = spec_vector_body();
    let h = negotiate::request_hash(&body).unwrap();
    assert_eq!(hex::encode(&h), "09ba86036e501ace271e04c429a4dd951251466ce3196d2b58e965eb6ce49d34");
    let key = Pubkey::from_base58("4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4").unwrap().0;
    let nonce: [u8; 16] = hex::decode_n("0123456789abcdef0123456789abcdef").unwrap();
    let sol = hex::decode("90f2010000000000").unwrap();
    let d = negotiate::maker_pow_digest(&key, &nonce, &h, &sol);
    assert_eq!(hex::encode(&d), "000023bbb95e61d0a898c124873d81e1457f8ffabc783fb556441f53fd432943");
    // The solver finds the same (first) solution of the vector at 16 bits.
    let found = negotiate::solve_maker_pow(
        "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4",
        "0123456789abcdef0123456789abcdef",
        &hex::encode(&h),
        16,
        0x01f000,
        0x1000,
    )
    .unwrap();
    assert_eq!(found.as_deref(), Some("90f2010000000000"));
}

#[test]
fn jcs_sorts_by_utf16_escapes_like_json_stringify_and_refuses_floats() {
    let v = json!({ "b": 1, "a": [true, null, "x\u{1}\n\"/\u{e9}"], "\u{20ac}": -2, "A": {} });
    assert_eq!(
        negotiate::jcs(&v).unwrap(),
        "{\"A\":{},\"a\":[true,null,\"x\\u0001\\n\\\"/\u{e9}\"],\"b\":1,\"\u{20ac}\":-2}"
    );
    assert!(negotiate::jcs(&json!({ "p": 1.5 })).is_err());
}

#[test]
fn maker_pow_solver_refuses_excessive_bits() {
    let r = negotiate::solve_maker_pow(
        "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4",
        "0123456789abcdef0123456789abcdef",
        &"00".repeat(32),
        25,
        0,
        10,
    );
    assert!(r.is_err());
}

// ------------------------------------------------------------- quote/init --

const MAKER_KEY: &str = "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4";
const NONCE: &str = "0123456789abcdef0123456789abcdef";

fn quote(direction: &str, asset: &str) -> Value {
    json!({
        "ask_e8": "5041090935", "bid_e8": "4966224481", "asset": asset, "asset_status": "OK",
        "claim_stipend_lamports": "5000000", "claim_window_s": 1800, "deployer_fee_bps": profile::ESCROW_FEE_BPS,
        "deployer_fee_lamports": "500000", "direction": direction, "escrow_program_id": profile::ESCROW_PROGRAM_ID,
        "expires_at": 2_000_000_000i64, "include_oracle_memo_default": true, "maker_key": MAKER_KEY,
        "payout_amount": "100000000",
        "pow_challenge": { "expires_at": 2_000_000_000i64, "maker_key": MAKER_KEY, "nonce_hex": NONCE, "pow_bits": 12 },
        "price_e8": "4966224481", "quote_id": NONCE, "t0_offset_s": 3600, "t2_offset_s": 14400,
        "target_amount": "4966224481000", "target_min_conf": 10,
        "signed_quote": { "quote_id": NONCE, "signature_hex": "00" }
    })
}

fn req(direction: &str, asset: &str) -> QuoteRequest {
    QuoteRequest { direction: direction.into(), asset: asset.into(), payout_amount: 100_000_000 }
}

#[test]
fn quote_check_accepts_the_requested_quote_and_refuses_every_mismatch() {
    let ok =
        negotiate::check_quote(&quote("sol_to_zph", "zephyr:ZSD"), &req("sol_to_zph", "zephyr:ZSD"), 1_900_000_000)
            .unwrap();
    assert_eq!(ok["role"], "alice");
    assert_eq!(ok["t0_profile"], "maker_bob");
    assert_eq!(ok["wire_asset"], "ZSD");
    let ok =
        negotiate::check_quote(&quote("zph_to_sol", "zephyr:ZPH"), &req("zph_to_sol", "zephyr:ZPH"), 1_900_000_000)
            .unwrap();
    assert_eq!(ok["role"], "bob");
    assert_eq!(ok["t0_profile"], "standard");

    let bad = |f: &dyn Fn(&mut Value), r: QuoteRequest| {
        let mut q = quote("sol_to_zph", "zephyr:ZPH");
        f(&mut q);
        negotiate::check_quote(&q, &r, 1_900_000_000).unwrap_err()
    };
    let r = || req("sol_to_zph", "zephyr:ZPH");
    assert!(bad(&|_| {}, req("sol_to_zph", "zephyr:ZRS")).contains("Neg-2"));
    assert!(bad(&|_| {}, req("zph_to_sol", "zephyr:ZPH")).contains("direction"));
    assert!(bad(&|q| q["escrow_program_id"] = json!(MAKER_KEY), r()).contains("escrow program"));
    assert!(bad(&|q| q["deployer_fee_bps"] = json!(200), r()).contains("deployer fee"));
    assert!(bad(&|q| q["payout_amount"] = json!("100000001"), r()).contains("lamports"));
    assert!(bad(&|q| q["pow_challenge"]["pow_bits"] = json!(30), r()).contains("PoW bits"));
    assert!(bad(&|q| q["quote_id"] = json!("ff".repeat(16)), r()).contains("nonce"));
    assert!(bad(&|q| q["signed_quote"]["quote_id"] = json!("ff".repeat(16)), r()).contains("signed_quote"));
    assert!(bad(&|q| q["target_min_conf"] = json!(0), r()).contains("target_min_conf"));
    assert!(bad(&|q| q["asset_status"] = json!("PAUSED"), r()).contains("status"));
    assert!(bad(&|q| q["claim_stipend_lamports"] = json!(5.0), r()).contains("float"));
    assert!(bad(&|q| q["expires_at"] = json!(1), r()).contains("expired"));
    // Above the Devnet per-swap cap.
    let mut q = quote("sol_to_zph", "zephyr:ZPH");
    q["payout_amount"] = json!("2000000000");
    let mut rr = r();
    rr.payout_amount = 2_000_000_000;
    assert!(negotiate::check_quote(&q, &rr, 1_900_000_000).unwrap_err().contains("cap"));
}

struct Parties {
    alice_root: WalletRoot,
    bob_root: WalletRoot,
}

fn terms_for(p: &Parties, asset: &str) -> CommonSwapTerms {
    let prog = Pubkey::from_base58(profile::ESCROW_PROGRAM_ID).unwrap();
    let a = new_offer(Role::Alice, &p.alice_root.swap_seed(), &prog, &mut rand_core::OsRng);
    let b = new_offer(Role::Bob, &p.bob_root.swap_seed(), &prog, &mut rand_core::OsRng);
    CommonSwapTerms {
        asset_chain_tag: asset.into(),
        alice_refund_auth: parnote_sdk_core::keys::address(&p.alice_root.alice_refund_auth(0)).to_base58(),
        bob_claim_auth: parnote_sdk_core::keys::address(&p.bob_root.bob_claim_auth(0)).to_base58(),
        s_a_hex: hex::encode(&a.spend_pub),
        s_b_hex: hex::encode(&b.spend_pub),
        u_a_hex: hex::encode(&a.view_pub),
        u_b_hex: hex::encode(&b.view_pub),
        alice_salt_hex: hex::encode(&a.salt),
        bob_salt_hex: hex::encode(&b.salt),
        zeph_height_hint: 600_000,
        payout_amount: 100_000_000,
        claim_stipend: 5_000_000,
        target_amount: 4_966_224_481_000,
        t0: 1_900_010_000,
        t_ready_deadline: 1_900_020_000,
        t2: 1_900_040_000,
        claim_window: 1800,
        target_min_conf: 10,
    }
}

fn init_for(t: &CommonSwapTerms) -> Value {
    let core = t.to_core().unwrap();
    let prog = Pubkey::from_base58(profile::ESCROW_PROGRAM_ID).unwrap();
    let addrs = core.addresses(&prog);
    json!({
        "swap_id_hex": hex::encode(&addrs.terms_hash), "state_pda": addrs.state.to_base58(),
        "terms_hex": hex::encode(&core.to_bytes()),
        "maker_poks": { "spend_pok_hex": "ab".repeat(64), "view_pok_hex": "cd".repeat(64) },
        "bid_e8": "4966224481", "ask_e8": "5041090935", "include_oracle_memo": false, "oracle_memo": null,
        "session_token": "tok-abc_123", "expires_at": 1_900_000_100i64
    })
}

fn offer_of(t: &CommonSwapTerms, role: &str) -> TakerOffer {
    let (auth, s, u, salt) = match role {
        "alice" => (&t.alice_refund_auth, &t.s_a_hex, &t.u_a_hex, &t.alice_salt_hex),
        _ => (&t.bob_claim_auth, &t.s_b_hex, &t.u_b_hex, &t.bob_salt_hex),
    };
    TakerOffer {
        auth: auth.clone(),
        spend_pub_hex: s.clone(),
        view_pub_hex: u.clone(),
        salt_hex: salt.clone(),
        zeph_height_hint: 600_005,
        include_oracle_memo: false,
    }
}

fn checked_quote(direction: &str, asset: &str) -> Value {
    let mut q = quote(direction, asset);
    q["target_amount"] = json!("4966224481000");
    negotiate::check_quote(&q, &req(direction, asset), 1_900_000_000).unwrap()
}

#[test]
fn init_body_hash_covers_everything_but_the_solution() {
    let p = Parties { alice_root: WalletRoot::from_bytes([1; 64]), bob_root: WalletRoot::from_bytes([2; 64]) };
    let t = terms_for(&p, "zephyr:ZPH");
    let q = checked_quote("sol_to_zph", "zephyr:ZPH");
    let (body, h) = negotiate::init_body(&q, &offer_of(&t, "alice")).unwrap();
    assert_eq!(body["pow"], json!({ "nonce_hex": NONCE }));
    assert_eq!(body["signed_quote"]["quote_id"], NONCE);
    assert_eq!(body["opening"], "open_swap_public");
    let mut with_sol = body.clone();
    with_sol["pow"]["solution_hex"] = json!("0011223344556677");
    assert_eq!(negotiate::request_hash(&with_sol).unwrap(), h);
    let expect: [u8; 32] = Sha256::digest(negotiate::jcs(&body).unwrap().as_bytes()).into();
    assert_eq!(h, expect);
}

#[test]
fn init_check_binds_terms_to_the_quote_and_the_takers_own_offer_in_both_directions() {
    let p = Parties { alice_root: WalletRoot::from_bytes([3; 64]), bob_root: WalletRoot::from_bytes([4; 64]) };
    for (direction, role) in [("sol_to_zph", "alice"), ("zph_to_sol", "bob")] {
        let t = terms_for(&p, "zephyr:ZYS");
        let q = checked_quote(direction, "zephyr:ZYS");
        let offer = offer_of(&t, role);
        let ok = negotiate::check_init(&init_for(&t), &q, &offer).unwrap();
        assert_eq!(ok["role"], role);
        assert_eq!(ok["terms"]["asset_chain_tag"], "zephyr:ZYS");
        assert_eq!(ok["terms"]["target_amount"], json!(4_966_224_481_000u64));

        // Another asset (Neg-2), other amounts, another taker key, a foreign
        // swap id or state PDA, a memo the taker refused: all refused.
        let mut t2 = t.clone();
        t2.asset_chain_tag = "zephyr:ZPH".into();
        assert!(negotiate::check_init(&init_for(&t2), &q, &offer).unwrap_err().contains("Neg-2"));
        let mut t3 = t.clone();
        t3.payout_amount += 1;
        assert!(negotiate::check_init(&init_for(&t3), &q, &offer).unwrap_err().contains("amounts"));
        let mut t4 = t.clone();
        if role == "alice" {
            t4.alice_salt_hex = "00".repeat(16)
        } else {
            t4.bob_salt_hex = "00".repeat(16)
        }
        assert!(negotiate::check_init(&init_for(&t4), &q, &offer).unwrap_err().contains("own keys"));
        let mut i = init_for(&t);
        i["swap_id_hex"] = json!("00".repeat(32));
        assert!(negotiate::check_init(&i, &q, &offer).unwrap_err().contains("terms hash"));
        let mut i = init_for(&t);
        i["state_pda"] = json!(MAKER_KEY);
        assert!(negotiate::check_init(&i, &q, &offer).unwrap_err().contains("state"));
        let mut i = init_for(&t);
        i["include_oracle_memo"] = json!(true);
        i["oracle_memo"] = json!("PNQ1:ZYS:x:1:2");
        assert!(negotiate::check_init(&i, &q, &offer).unwrap_err().contains("opted out"));
        let mut t5 = t.clone();
        t5.zeph_height_hint = offer.zeph_height_hint + 1;
        assert!(negotiate::check_init(&init_for(&t5), &q, &offer).unwrap_err().contains("height hint"));
    }
}

// --------------------------------------------------------- observed wallet --

fn split() -> CommonSplitAddress {
    let v = Scalar::from_bytes_mod_order([7; 32]);
    let s = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order([9; 32])).compress().to_bytes();
    CommonSplitAddress::from_core(&SplitAddress::new(s, &v).unwrap())
}

fn wallet(view: TargetView) -> (Arc<ObservedWallet>, Arc<Mutex<Learned>>) {
    let learned = Arc::new(Mutex::new(Learned::default()));
    (Arc::new(ObservedWallet { view, wire_asset: "ZSD".into(), learned: Arc::clone(&learned) }), learned)
}

fn lock_req(asset: &str) -> CommonLockCheckRequest {
    CommonLockCheckRequest {
        split: split(),
        view_key_hex: "07".repeat(32),
        asset_type: asset.into(),
        target_amount: 5,
        target_min_conf: 10,
        zeph_height_hint: 600_000,
        bound_tx_hash: None,
        bound_output_key: None,
    }
}

fn sweep_req(asset: &str) -> CommonSweepRequest {
    CommonSweepRequest {
        split: split(),
        spend_key_hex: "09".repeat(32),
        view_key_hex: "07".repeat(32),
        asset_type: asset.into(),
        restore_height: 599_990,
        destination: "ZEPHYR-destination".into(),
    }
}

#[test]
fn observed_wallet_answers_reads_from_the_view_and_defers_every_write() {
    let (w, learned) = wallet(TargetView::default());
    // No view: reads fail (the engine then sees no target observation).
    assert!(w.get_chain_tip().is_err());
    assert!(w.is_chain_paused().is_err());
    assert!(w.check_lock_output(lock_req("ZSD")).is_err());
    // The plan is recorded even without a verdict, so the Worker learns what to observe.
    assert_eq!(learned.lock().unwrap().plan.as_ref().unwrap().target_min_conf, 10);
    // A lock is deferred with its public request, never sent here.
    assert!(w.send_to_split_address(split(), "ZSD".into(), 5).is_err());
    match learned.lock().unwrap().deferred.take() {
        Some(Deferred::Lock { split_address, amount }) => {
            assert_eq!(split_address, split().address);
            assert_eq!(amount, 5);
        }
        other => panic!("expected a deferred lock, got {other:?}"),
    }
    // The two-phase build is declined (one-step lock); a persisted relay is refused.
    assert_eq!(w.build_split_lock(split(), "ZSD".into(), 5).unwrap(), None);
    // Without a logged relay outcome, own history is Unknown (never NotFound).
    assert_eq!(w.own_outgoing_to_split(split(), "ZSD".into()).unwrap(), CommonOwnOutgoing::Unknown);
    // A sweep is deferred with its keys kept in Rust (redacted Debug).
    assert!(w.sweep_split_output(sweep_req("ZSD")).is_err());
    let d = learned.lock().unwrap().deferred.take().unwrap();
    let dbg = format!("{d:?}");
    assert!(!dbg.contains(&"09".repeat(32)) && !dbg.contains(&"07".repeat(32)), "{dbg}");
    // Another asset than the session's is refused outright (Neg-2).
    assert!(w.send_to_split_address(split(), "ZPH".into(), 5).is_err());
    assert!(learned.lock().unwrap().deferred.is_none());
    assert!(w.check_lock_output(lock_req("ZRS")).is_err());
    assert!(w.sweep_split_output(sweep_req("ZYS")).is_err());
    assert!(learned.lock().unwrap().deferred.is_none());
}

#[test]
fn observed_wallet_returns_the_workers_view_and_receipts() {
    let h = "ab".repeat(32);
    let view = TargetView::parse(
        &json!({
            "tip": 600_010, "paused": false,
            "lock": { "verdict": "confirmed", "tx_hash": h, "output_key": "cd".repeat(32), "amount": "5" },
            "sweep_confirmed": "ef".repeat(32),
            "own_outgoing": { "status": "found", "tx_hash": h },
            "sweep_receipt": { "tx_hashes": ["ef".repeat(32)], "amount": "5", "fee": "1" }
        })
        .to_string(),
    )
    .unwrap();
    let (w, learned) = wallet(view);
    assert_eq!(w.get_chain_tip().unwrap(), 600_010);
    assert!(!w.is_chain_paused().unwrap());
    assert!(matches!(w.check_lock_output(lock_req("ZSD")).unwrap(), CommonLockVerdict::Confirmed { amount: 5, .. }));
    assert_eq!(
        w.own_outgoing_to_split(split(), "ZSD".into()).unwrap(),
        CommonOwnOutgoing::Found { tx_hash: h.clone() }
    );
    let r: CommonSweepReceipt = w.sweep_split_output(sweep_req("ZSD")).unwrap();
    assert_eq!(r.tx_hashes, vec!["ef".repeat(32)]);
    assert!(learned.lock().unwrap().deferred.is_none());
    // Only a confirmation of a hash the engine asks about counts.
    assert_eq!(w.sweep_confirmed(vec!["ef".repeat(32)], 10).unwrap(), Some("ef".repeat(32)));
    assert_eq!(w.sweep_confirmed(vec!["01".repeat(32)], 10).unwrap(), None);
    assert_eq!(learned.lock().unwrap().sweep_query.as_ref().unwrap().1, 10);
}

#[test]
fn target_view_parse_is_strict() {
    for bad in [
        json!({ "tip": -1 }),
        json!({ "tip": 1.5 }),
        json!({ "paused": "no" }),
        json!({ "lock": { "verdict": "maybe" } }),
        json!({ "lock": { "verdict": "pending", "tx_hash": "AB".repeat(32) } }),
        json!({ "lock": { "verdict": "confirmed", "tx_hash": "ab".repeat(32), "output_key": "cd".repeat(32) } }),
        json!({ "own_outgoing": { "status": "sent" } }),
        json!({ "sweep_receipt": { "tx_hashes": [] } }),
        json!({ "sweep_confirmed": "xyz" }),
    ] {
        assert!(TargetView::parse(&bad.to_string()).is_err(), "{bad}");
    }
    assert_eq!(TargetView::parse("{}").unwrap(), TargetView::default());
}

// ---------------------------------------------------------- lock verdict --

/// A synthetic RingCT v2 transaction paying `amount` of `wire_asset` to the
/// split address `(S, V)` from a random transaction key.
fn lock_tx(split: &CommonSplitAddress, v: &Scalar, amount: u64, wire_asset: &str, unlock_time: u64) -> Value {
    let r = Scalar::from_bytes_mod_order([0x5a; 32]);
    let big_r = (ED25519_BASEPOINT_TABLE * &r).compress().to_bytes();
    let s_pt = CompressedEdwardsY(hex::decode_n::<32>(&split.spend_hex).unwrap()).decompress().unwrap();
    let r_pt = CompressedEdwardsY(big_r).decompress().unwrap();
    let deriv = (r_pt * v).mul_by_cofactor().compress().to_bytes();
    let mut idx = Vec::new();
    write_varint(&mut idx, 0);
    let hs = h_s(&[&deriv[..], &idx]);
    let key = (ED25519_BASEPOINT_TABLE * &hs + s_pt).compress().to_bytes();
    let mask = keccak256(&[b"amount", hs.as_bytes()]);
    let mut enc = amount.to_le_bytes();
    for i in 0..8 {
        enc[i] ^= mask[i];
    }
    let mut extra = vec![1u8];
    extra.extend_from_slice(&big_r);
    json!({
        "version": 2, "unlock_time": unlock_time, "vin": [],
        "vout": [{ "amount": 0, "target": { "tagged_key": { "key": hex::encode(&key), "asset_type": wire_asset, "view_tag": "00" } } }],
        "extra": extra,
        "rct_signatures": { "type": 6, "ecdhInfo": [{ "amount": hex::encode(&enc) }] }
    })
}

fn daemon(hash: &str, tx: &Value, confirmations: u64) -> Value {
    json!({ "status": "OK", "untrusted": false, "txs": [{
        "tx_hash": hash, "as_json": tx.to_string(), "in_pool": false, "double_spend_seen": false,
        "block_height": 600_001, "confirmations": confirmations
    }]})
}

fn history(hash: &str, amount: u64, asset: &str, locked: bool) -> Value {
    json!([{ "hash": hash, "is_locked": locked,
             "incoming": [{ "amount": amount.to_string(), "asset": asset, "account_index": 0, "subaddress_index": 0 }] }])
}

#[test]
fn lock_verdict_from_browser_history_matches_the_section_10_2_predicate() {
    let v = Scalar::from_bytes_mod_order([0x11; 32]);
    let s = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order([0x22; 32])).compress().to_bytes();
    let split = CommonSplitAddress::from_core(&SplitAddress::new(s, &v).unwrap());
    let vk = hex::encode(&v.to_bytes());
    let hash = "ab".repeat(32);
    let amount = 4_966_224_481_000u64;
    let plan =
        json!({ "split_address": split.address, "asset": "ZSD", "target_amount": amount.to_string(), "min_conf": 10 });
    let tx = lock_tx(&split, &v, amount, "ZSD", 0);

    // The output key is found by derivation and the RingCT amount decrypts.
    let outs = zephyr_view::outputs_to_split(&tx, &split, &vk).unwrap();
    assert_eq!(outs.len(), 1);
    assert_eq!(outs[0].2, Some(amount));

    let verdict = |tx: &Value, conf: u64, hist: &Value| {
        zephyr_view::lock_verdict(&plan, &vk, hist, &daemon(&hash, tx, conf), None, "", "").unwrap()
    };
    let ok = verdict(&tx, 12, &history(&hash, amount, "ZSD", false));
    assert_eq!(ok["verdict"], "confirmed", "{ok}");
    assert_eq!(ok["amount"], amount.to_string());
    assert_eq!(ok["output_key"], outs[0].1);
    // The view-only wallet's own result parses back into the engine's view.
    let tv = TargetView::parse(&json!({ "lock": ok }).to_string()).unwrap();
    assert!(matches!(tv.lock, Some(CommonLockVerdict::Confirmed { .. })));

    // Below the depth: pending (the lock is visible, item 9).
    assert_eq!(verdict(&tx, 3, &history(&hash, amount, "ZSD", true))["verdict"], "pending");
    // Another asset on the wire or in the wallet view (Neg-2): rejected.
    let zph = lock_tx(&split, &v, amount, "ZPH", 0);
    assert_eq!(verdict(&zph, 12, &history(&hash, amount, "ZPH", false))["verdict"], "rejected");
    // Less than the target: rejected; a wallet amount the wire contradicts: rejected.
    assert_eq!(
        verdict(&lock_tx(&split, &v, amount - 1, "ZSD", 0), 12, &history(&hash, amount - 1, "ZSD", false))["verdict"],
        "rejected"
    );
    assert_eq!(verdict(&tx, 12, &history(&hash, amount + 1, "ZSD", false))["verdict"], "rejected");
    // A time-locked output: rejected.
    assert_eq!(
        verdict(&lock_tx(&split, &v, amount, "ZSD", 9), 12, &history(&hash, amount, "ZSD", false))["verdict"],
        "rejected"
    );
    // Nothing in the history: not found.
    assert_eq!(verdict(&tx, 12, &json!([]))["verdict"], "not_found");
    // A view key that does not belong to the split address is an error.
    let other = hex::encode(&Scalar::from_bytes_mod_order([0x33; 32]).to_bytes());
    assert!(
        zephyr_view::lock_verdict(
            &plan,
            &other,
            &history(&hash, amount, "ZSD", false),
            &daemon(&hash, &tx, 12),
            None,
            "",
            ""
        )
        .is_err()
    );
    // A daemon that is not OK is an error, never "not found".
    let mut d = daemon(&hash, &tx, 12);
    d["status"] = json!("BUSY");
    assert!(zephyr_view::lock_verdict(&plan, &vk, &history(&hash, amount, "ZSD", false), &d, None, "", "").is_err());
}

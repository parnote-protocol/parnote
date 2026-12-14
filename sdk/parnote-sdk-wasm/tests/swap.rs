// SPDX-License-Identifier: MIT OR Apache-2.0
//! `W-2` gate tests of the browser swap session bindings: the maker API
//! taker side (JCS and PoW against the `MAKER_API.md` Section 5.1 vector,
//! quote and init checks, the user-approved price bounds of `W2-01`), the
//! observed wallet that defers every target-chain write to the Worker, the
//! observation plan of a resumed, already settled swap (`W2-03`), and the
//! Section 10.2 lock verdict rebuilt from a browser wallet history and a
//! daemon transaction.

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
    negotiate::{self, PriceBounds, QuoteRequest, TakerOffer},
    profile,
    swap::{Deferred, Learned, ObservedWallet, TargetView, observe_plan_json},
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

/// The quoted `t2_offset_s` of the maker policy (`72h` Maker = Alice for
/// `zph_to_sol`, `7d` Taker = Alice for `sol_to_zph`).
fn policy_t2_offset(direction: &str) -> i64 {
    if direction == "zph_to_sol" {
        parnote_sdk_core::consts::POLICY_T2_MAKER_ALICE_S
    } else {
        parnote_sdk_core::consts::POLICY_T2_TAKER_ALICE_S
    }
}

/// The negotiation time of the fixtures (`check_quote`'s `now_utc`).
const NEGOTIATED_AT: i64 = 1_900_000_000;

fn quote(direction: &str, asset: &str) -> Value {
    json!({
        "ask_e8": "5041090935", "bid_e8": "4966224481", "asset": asset, "asset_status": "OK",
        "claim_stipend_lamports": "5000000", "claim_window_s": 1800, "deployer_fee_bps": profile::ESCROW_FEE_BPS,
        "deployer_fee_lamports": "500000", "direction": direction, "escrow_program_id": profile::ESCROW_PROGRAM_ID,
        "expires_at": 2_000_000_000i64, "include_oracle_memo_default": true, "maker_key": MAKER_KEY,
        "payout_amount": "100000000",
        "pow_challenge": { "expires_at": 2_000_000_000i64, "maker_key": MAKER_KEY, "nonce_hex": NONCE, "pow_bits": 12 },
        "price_e8": "4966224481", "quote_id": NONCE, "t0_offset_s": 3600, "t2_offset_s": policy_t2_offset(direction),
        "target_amount": "4966224481000", "target_min_conf": 10,
        "signed_quote": { "quote_id": NONCE, "signature_hex": "00" }
    })
}

/// Bounds about 1% around the fixture's `target_amount` (4,966,224,481,000)
/// and twice its stipend, as the page derives them from the indicative quote.
fn bounds() -> PriceBounds {
    PriceBounds {
        min_target_amount: Some(4_916_562_236_190),
        max_target_amount: Some(5_015_886_725_810),
        max_claim_stipend: 10_000_000,
    }
}

fn req(direction: &str, asset: &str) -> QuoteRequest {
    QuoteRequest { direction: direction.into(), asset: asset.into(), payout_amount: 100_000_000, bounds: bounds() }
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

#[test]
fn quote_check_refuses_a_lowball_or_inflated_quote_outside_the_user_approved_bounds() {
    let check = |direction: &str, f: &dyn Fn(&mut Value), b: PriceBounds| {
        let mut q = quote(direction, "zephyr:ZPH");
        f(&mut q);
        let mut r = req(direction, "zephyr:ZPH");
        r.bounds = b;
        negotiate::check_quote(&q, &r, 1_900_000_000)
    };
    // Inside the bounds: accepted, and the bounds travel with the checked quote.
    let ok = check("sol_to_zph", &|_| {}, bounds()).unwrap();
    assert_eq!(PriceBounds::parse(&ok["bounds"]).unwrap(), bounds());
    check("zph_to_sol", &|_| {}, bounds()).unwrap();

    // sol_to_zph: a maker answering target_amount = 1 (Alice's SOL for one
    // atom) or anything just below the approved minimum is refused.
    let e = check("sol_to_zph", &|q| q["target_amount"] = json!("1"), bounds()).unwrap_err();
    assert!(e.contains("below the user-approved minimum"), "{e}");
    let e = check("sol_to_zph", &|q| q["target_amount"] = json!("4916562236189"), bounds()).unwrap_err();
    assert!(e.contains("below"), "{e}");
    // zph_to_sol: an inflated target_amount (Bob's unlocked Zephyr for dust
    // SOL) or anything just above the approved maximum is refused.
    let e = check("zph_to_sol", &|q| q["target_amount"] = json!("4966224481000000"), bounds()).unwrap_err();
    assert!(e.contains("above the user-approved maximum"), "{e}");
    let e = check("zph_to_sol", &|q| q["target_amount"] = json!("5015886725811"), bounds()).unwrap_err();
    assert!(e.contains("above"), "{e}");
    // An inflated claim stipend is refused in both directions.
    for d in ["sol_to_zph", "zph_to_sol"] {
        let e = check(d, &|q| q["claim_stipend_lamports"] = json!("500000000"), bounds()).unwrap_err();
        assert!(e.contains("claim_stipend"), "{e}");
    }
    // The taker's own side must be bounded: no minimum for Alice, no maximum
    // for Bob, and the quote is refused whatever it says.
    let no_min = PriceBounds { min_target_amount: None, ..bounds() };
    assert!(check("sol_to_zph", &|_| {}, no_min).unwrap_err().contains("min_target_amount"));
    let zero_min = PriceBounds { min_target_amount: Some(0), ..bounds() };
    assert!(check("sol_to_zph", &|_| {}, zero_min).unwrap_err().contains("min_target_amount"));
    let no_max = PriceBounds { max_target_amount: None, ..bounds() };
    assert!(check("zph_to_sol", &|_| {}, no_max).unwrap_err().contains("max_target_amount"));
    // The other side's bound is optional.
    check("sol_to_zph", &|_| {}, no_max).unwrap();
    check("zph_to_sol", &|_| {}, no_min).unwrap();

    // Parsing: decimal strings, the stipend bound is mandatory.
    let parsed = PriceBounds::parse(&json!({ "min_target_amount": "7", "max_claim_stipend_lamports": "9" })).unwrap();
    assert_eq!(parsed, PriceBounds { min_target_amount: Some(7), max_target_amount: None, max_claim_stipend: 9 });
    assert!(PriceBounds::parse(&json!({ "min_target_amount": "7" })).is_err());
    assert!(PriceBounds::parse(&json!({ "min_target_amount": 7, "max_claim_stipend_lamports": "9" })).is_err());
    assert!(PriceBounds::parse(&json!({ "min_target_amount": "-1", "max_claim_stipend_lamports": "9" })).is_err());
    assert!(PriceBounds::parse(&json!("7")).is_err());
}

/// v2.3 port (`walletd` parity): the quote's `t2_offset_s` must reach the
/// direction-aware policy minimum (`min_t2_offset_for_policy`, never below the
/// `MIN_REFUND_WINDOW` floor), stay within 30 days, and its claim window must
/// reach `SDK_CLAIM_WINDOW_FLOOR`; the offsets and the negotiation time travel
/// with the checked quote.
#[test]
fn quote_check_enforces_policy_t2_refund_floor_and_claim_window_floor() {
    use parnote_sdk_core::{
        consts::{MIN_REFUND_WINDOW, POLICY_T2_MAKER_ALICE_S, POLICY_T2_TAKER_ALICE_S},
        swap::rules::min_t2_offset_for_policy,
    };
    let check = |direction: &str, f: &dyn Fn(&mut Value)| {
        let mut q = quote(direction, "zephyr:ZPH");
        f(&mut q);
        negotiate::check_quote(&q, &req(direction, "zephyr:ZPH"), NEGOTIATED_AT)
    };
    let ok = check("sol_to_zph", &|_| {}).unwrap();
    assert_eq!(ok["t0_offset_s"], 3600);
    assert_eq!(ok["t2_offset_s"], POLICY_T2_TAKER_ALICE_S);
    assert_eq!(ok["negotiated_at"], NEGOTIATED_AT);
    check("zph_to_sol", &|_| {}).unwrap();
    // Taker = Alice: anything below 7 d is refused, including the bare 24 h refund floor.
    let bare = 3_600 + 3_600 + 1_800 + MIN_REFUND_WINDOW;
    assert_eq!(min_t2_offset_for_policy(false, 3_600, 10, 1_800), POLICY_T2_TAKER_ALICE_S);
    let e = check("sol_to_zph", &|q| q["t2_offset_s"] = json!(bare)).unwrap_err();
    assert!(e.contains("policy minimum"), "{e}");
    let e = check("sol_to_zph", &|q| q["t2_offset_s"] = json!(POLICY_T2_TAKER_ALICE_S - 1)).unwrap_err();
    assert!(e.contains("policy minimum"), "{e}");
    // Maker = Alice: 72 h is the minimum.
    let e = check("zph_to_sol", &|q| q["t2_offset_s"] = json!(POLICY_T2_MAKER_ALICE_S - 1)).unwrap_err();
    assert!(e.contains("policy minimum"), "{e}");
    check("zph_to_sol", &|q| q["t2_offset_s"] = json!(POLICY_T2_MAKER_ALICE_S)).unwrap();
    // A slow confirmation tier lifts the floor above the policy default (refund floor wins).
    let deep = min_t2_offset_for_policy(true, 3_600, 1_000, 1_800);
    assert!(deep > POLICY_T2_MAKER_ALICE_S);
    assert!(check("zph_to_sol", &|q| q["target_min_conf"] = json!(1_000)).unwrap_err().contains("policy minimum"));
    // Above 30 days, a missing offset, and a sub-floor claim window are refused.
    assert!(check("zph_to_sol", &|q| q["t2_offset_s"] = json!(30 * 86_400 + 1)).unwrap_err().contains("above"));
    assert!(check("zph_to_sol", &|q| drop(q.as_object_mut().unwrap().remove("t2_offset_s"))).is_err());
    assert!(check("zph_to_sol", &|q| q["claim_window_s"] = json!(1_200)).unwrap_err().contains("1,800"));
}

/// v2.3 port (`walletd` P2-2): the signed terms must sit at the quoted offsets
/// from the negotiation time; `t_ready_deadline` is anchored to `t0_offset_s +
/// ready_span` (never `t2 - claim_window`), the claim window reaches the
/// `SDK_CLAIM_WINDOW_FLOOR`, and the refund window is at least `MIN_REFUND_WINDOW`.
#[test]
fn init_check_binds_timelocks_and_anchors_the_ready_deadline() {
    use negotiate::{TIMELOCK_SKEW_S, TIMELOCK_SLACK_S};
    let p = Parties { alice_root: WalletRoot::from_bytes([7; 64]), bob_root: WalletRoot::from_bytes([8; 64]) };
    assert_eq!(negotiate::ready_span_s(10), 3_600);
    assert_eq!(negotiate::ready_span_s(60), 14_400);
    for (direction, role) in [("sol_to_zph", "alice"), ("zph_to_sol", "bob")] {
        let t = terms_for(&p, "zephyr:ZPH", direction);
        let offer = offer_of(&t, role);
        let q = checked_quote(direction, "zephyr:ZPH");
        negotiate::check_init(&init_for(&t), &q, &offer).unwrap();
        let refused = |f: &dyn Fn(&mut CommonSwapTerms)| {
            let mut tt = t.clone();
            f(&mut tt);
            negotiate::check_init(&init_for(&tt), &q, &offer).unwrap_err()
        };
        assert!(refused(&|tt| tt.t0 += TIMELOCK_SLACK_S + 1_000).contains("t0"));
        assert!(refused(&|tt| tt.t0 -= TIMELOCK_SKEW_S + 1_000).contains("t0"));
        assert!(refused(&|tt| tt.t2 += 86_400).contains("t2"));
        assert!(refused(&|tt| tt.t2 -= TIMELOCK_SKEW_S + 2_000).contains("t2"));
        // Ready deadline: the exact bound passes, one second more is refused.
        let bound = NEGOTIATED_AT + 3_600 + 3_600 + TIMELOCK_SLACK_S;
        let mut tt = t.clone();
        tt.t_ready_deadline = bound;
        negotiate::check_init(&init_for(&tt), &q, &offer).unwrap();
        assert!(refused(&|tt| tt.t_ready_deadline = bound + 1).contains("t_ready_deadline"));
        // The stretch the `t2 - claim_window` anchor would allow (days under the policy t2).
        let stretched = t.t2 - i64::from(t.claim_window) - parnote_sdk_core::consts::MIN_REFUND_WINDOW;
        assert!(stretched > bound + 100_000);
        assert!(refused(&|tt| tt.t_ready_deadline = stretched).contains("t_ready_deadline"));
        assert!(refused(&|tt| tt.t_ready_deadline = tt.t0).contains("t_ready_deadline"));
        // A checked quote without its negotiation time is never trusted.
        let mut bare = q.clone();
        bare.as_object_mut().unwrap().remove("negotiated_at");
        assert!(negotiate::check_init(&init_for(&t), &bare, &offer).unwrap_err().contains("negotiated_at"));
    }
    // Sub-floor claim window and a refund window below MIN_REFUND_WINDOW (direct timelock check).
    let t = terms_for(&p, "zephyr:ZPH", "zph_to_sol");
    let q = checked_quote("zph_to_sol", "zephyr:ZPH");
    let mut tt = t.clone();
    tt.claim_window = 1_200;
    assert!(negotiate::check_timelocks(&tt, &q).unwrap_err().contains("1,800"));
    let mut q_short = q.clone();
    q_short["t2_offset_s"] = json!(3_600 + 765 + 3_660 + 1_800 + 86_000);
    let mut tt = t.clone();
    tt.t2 = NEGOTIATED_AT + 3_600 + 765 + 3_660 + 1_800 + 86_000;
    assert!(negotiate::check_timelocks(&tt, &q_short).unwrap_err().contains("MIN_REFUND_WINDOW"));
}

struct Parties {
    alice_root: WalletRoot,
    bob_root: WalletRoot,
}

/// Honest terms as the maker builds them at the negotiation time: `t0` =
/// now + 3600 + TTL 45 + 120 + lock margin 600, `t_ready_deadline` = t0 +
/// ready span (3600) + 60, `t2` = now + the policy offset.
fn terms_for(p: &Parties, asset: &str, direction: &str) -> CommonSwapTerms {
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
        t0: NEGOTIATED_AT + 3_600 + 765,
        t_ready_deadline: NEGOTIATED_AT + 3_600 + 765 + 3_660,
        t2: NEGOTIATED_AT + policy_t2_offset(direction) + 60,
        claim_window: 1800,
        target_min_conf: 10,
        integrator_id: 0,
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
    negotiate::check_quote(&q, &req(direction, asset), NEGOTIATED_AT).unwrap()
}

#[test]
fn init_body_hash_covers_everything_but_the_solution() {
    let p = Parties { alice_root: WalletRoot::from_bytes([1; 64]), bob_root: WalletRoot::from_bytes([2; 64]) };
    let t = terms_for(&p, "zephyr:ZPH", "sol_to_zph");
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
        let t = terms_for(&p, "zephyr:ZYS", direction);
        let q = checked_quote(direction, "zephyr:ZYS");
        let offer = offer_of(&t, role);
        let ok = negotiate::check_init(&init_for(&t), &q, &offer).unwrap();
        assert_eq!(ok["role"], role);
        assert_eq!(ok["terms"]["asset_chain_tag"], "zephyr:ZYS");
        assert_eq!(ok["terms"]["target_amount"], json!(4_966_224_481_000u64));
        assert_eq!(ok["terms"]["integrator_id"], json!(0));

        // A maker-chosen opaque integrator_id is carried, never validated: it
        // is bound in the terms hash and survives the terms JSON round trip.
        for id in [1u32, 0x8001_E240, u32::MAX] {
            let ti = CommonSwapTerms { integrator_id: id, ..t.clone() };
            let ok = negotiate::check_init(&init_for(&ti), &q, &offer).unwrap();
            assert_eq!(ok["terms"]["integrator_id"], json!(id));
            assert_ne!(init_for(&ti)["swap_id_hex"], init_for(&t)["swap_id_hex"], "integrator_id is in terms_hash");
            assert_eq!(parnote_sdk_wasm::pure::terms_from_json(&ok["terms"]).unwrap(), ti);
        }
        // Terms JSON without the field (pre-integrator callers) means no integrator.
        let mut legacy = ok["terms"].clone();
        legacy.as_object_mut().unwrap().remove("integrator_id");
        assert_eq!(parnote_sdk_wasm::pure::terms_from_json(&legacy).unwrap().integrator_id, 0);
        legacy["integrator_id"] = json!(u64::from(u32::MAX) + 1);
        assert!(parnote_sdk_wasm::pure::terms_from_json(&legacy).is_err(), "not a u32");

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

#[test]
fn init_check_refuses_signed_terms_outside_the_user_approved_bounds() {
    let p = Parties { alice_root: WalletRoot::from_bytes([5; 64]), bob_root: WalletRoot::from_bytes([6; 64]) };
    for (direction, role) in [("sol_to_zph", "alice"), ("zph_to_sol", "bob")] {
        let t = terms_for(&p, "zephyr:ZPH", direction);
        let offer = offer_of(&t, role);
        let q = checked_quote(direction, "zephyr:ZPH");
        negotiate::check_init(&init_for(&t), &q, &offer).unwrap();

        // Bounds tightened past the terms: the terms are refused even though
        // they match the quote.
        let mut tight = q.clone();
        if role == "alice" {
            tight["bounds"]["min_target_amount"] = json!((t.target_amount + 1).to_string());
            assert!(negotiate::check_init(&init_for(&t), &tight, &offer).unwrap_err().contains("below"));
        } else {
            tight["bounds"]["max_target_amount"] = json!((t.target_amount - 1).to_string());
            assert!(negotiate::check_init(&init_for(&t), &tight, &offer).unwrap_err().contains("above"));
        }
        let mut stipend = q.clone();
        stipend["bounds"]["max_claim_stipend_lamports"] = json!((t.claim_stipend - 1).to_string());
        assert!(negotiate::check_init(&init_for(&t), &stipend, &offer).unwrap_err().contains("claim_stipend"));
        // A quote that lost its bounds is never trusted.
        let mut bare = q.clone();
        bare.as_object_mut().unwrap().remove("bounds");
        assert!(negotiate::check_init(&init_for(&t), &bare, &offer).unwrap_err().contains("price bounds"));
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

// ------------------------------------------------- observe plan (W2-03) --

#[test]
fn observe_plan_carries_the_sweep_query_of_a_resumed_settled_swap() {
    // Nothing learned yet: no plan.
    assert!(observe_plan_json(&Learned::default()).is_none());

    // A swap resumed after its escrow was Claimed or Refunded: the engine
    // reads the sweep receipt and asks for the sweep's depth, and never asks
    // for a lock check. The plan still carries the sweep query.
    let (w, learned) = wallet(
        TargetView::parse(
            &json!({ "tip": 600_100, "paused": false, "sweep_receipt": { "tx_hashes": ["ef".repeat(32)] } })
                .to_string(),
        )
        .unwrap(),
    );
    w.sweep_split_output(sweep_req("ZSD")).unwrap();
    assert_eq!(w.sweep_confirmed(vec!["ef".repeat(32)], 10).unwrap(), None);
    let l = learned.lock().unwrap();
    assert!(l.plan.is_none());
    let plan = observe_plan_json(&l).expect("a sweep-only plan");
    assert_eq!(plan["sweep_query"], json!({ "tx_hashes": ["ef".repeat(32)], "min_conf": 10 }));
    for k in ["split_address", "asset", "target_amount", "min_conf", "restore_height", "bound_tx_hash"] {
        assert!(plan[k].is_null(), "{k} must be null in a sweep-only plan");
    }
    drop(l);

    // The next step sees the Worker's confirmation of that hash.
    let (w2, _) = wallet(
        TargetView::parse(&json!({ "tip": 600_120, "paused": false, "sweep_confirmed": "ef".repeat(32) }).to_string())
            .unwrap(),
    );
    assert_eq!(w2.sweep_confirmed(vec!["ef".repeat(32)], 10).unwrap(), Some("ef".repeat(32)));

    // With a lock-check request the plan keeps its lock fields and the query.
    let (w3, learned3) = wallet(TargetView::parse(&json!({ "tip": 600_010, "paused": false }).to_string()).unwrap());
    let _ = w3.check_lock_output(lock_req("ZSD"));
    let _ = w3.sweep_confirmed(vec!["ef".repeat(32)], 10);
    let plan = observe_plan_json(&learned3.lock().unwrap()).unwrap();
    assert_eq!(plan["split_address"], json!(split().address));
    assert_eq!(plan["sweep_query"]["min_conf"], 10);
}
